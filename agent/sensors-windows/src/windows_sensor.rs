use ferrisetw::{
    EventRecord,
    parser::{Parser, Pointer},
    provider::{
        Provider,
        kernel_providers::{
            DISK_FILE_IO_PROVIDER, FILE_INIT_IO_PROVIDER, FILE_IO_PROVIDER, KernelProvider,
            TCP_IP_PROVIDER,
        },
    },
    schema_locator::SchemaLocator,
    trace::{KernelTrace, UserTrace},
};
use sentinelforge_agent_core::{
    FileDetails, FileEvent, Host, NetworkConnect, NetworkDetails, ProcessReference, ProcessStart,
    RawSource, SCHEMA_VERSION, format_timestamp, uuid_v4_from_random,
};
use sentinelforge_delivery::EventSender;
use std::{
    collections::HashMap,
    env,
    error::Error,
    io,
    net::IpAddr,
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::TrySendError,
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const KERNEL_PROCESS_PROVIDER: &str = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716";
const IMAGE_PROVIDER: &str = "5714ef98-c13d-48d0-94e3-1a271f7dc192";
const PROCESS_START_EVENT_ID: u16 = 1;
const PROCESS_KEYWORD: u64 = 0x10;
const FILE_CREATE_EVENT_ID: u16 = 32;
const FILE_DELETE_EVENT_ID: u16 = 35;
const FILE_CLOSE_EVENT_ID: u16 = 66;
const FILE_WRITE_EVENT_ID: u16 = 68;
const FILE_OBJECT_PATH_CAPACITY: usize = 65_536;
const PROCESS_PATH_CAPACITY: usize = 65_536;
const TCP_CONNECT_IPV4_EVENT_ID: u16 = 12;
const TCP_CONNECT_IPV6_EVENT_ID: u16 = 28;
const TCP_ACCEPT_IPV4_EVENT_ID: u16 = 15;
const TCP_ACCEPT_IPV6_EVENT_ID: u16 = 31;
const UDP_SEND_IPV4_EVENT_ID: u16 = 10;
const UDP_RECEIVE_IPV4_EVENT_ID: u16 = 11;
const UDP_SEND_IPV6_EVENT_ID: u16 = 26;
const UDP_RECEIVE_IPV6_EVENT_ID: u16 = 27;
const SOURCE: &str = "ETW";
const PROVIDER_NAME: &str = "Microsoft-Windows-Kernel-Process";
const FILE_PROVIDER_NAME: &str = "Windows-Kernel-FileIo";
const NETWORK_PROVIDER_NAME: &str = "Windows-Kernel-TcpIp";
const UDP_PROVIDER_NAME: &str = "Windows-Kernel-UdpIp";

static HOST: std::sync::OnceLock<Host> = std::sync::OnceLock::new();

pub fn run() -> Result<(), Box<dyn Error>> {
    let running = Arc::new(AtomicBool::new(true));
    let signal_state = running.clone();
    ctrlc::set_handler(move || signal_state.store(false, Ordering::SeqCst))?;
    run_with_shutdown(running)
}

pub fn run_with_shutdown(running: Arc<AtomicBool>) -> Result<(), Box<dyn Error>> {
    run_with_ready_callback(running, || {})
}

pub fn run_with_ready_callback<F>(
    running: Arc<AtomicBool>,
    on_ready: F,
) -> Result<(), Box<dyn Error>>
where
    F: FnOnce(),
{
    HOST.set(host_identity())
        .map_err(|_| "Windows sensor host identity was initialized more than once")?;
    let url =
        env::var("SF_GATEWAY_URL").unwrap_or_else(|_| sentinelforge_delivery::LOCAL_URL.into());
    let (event_sender, publisher) = sentinelforge_delivery::start(&url, running.clone())?;

    let file_event_sender = event_sender.clone();
    let file_paths = Arc::new(Mutex::new(HashMap::<usize, String>::new()));
    let callback_file_paths = file_paths.clone();
    let process_paths = Arc::new(Mutex::new(HashMap::<u32, String>::new()));
    let file_process_paths = process_paths.clone();
    let file_provider = Provider::kernel(&KernelProvider::new(
        FILE_IO_PROVIDER.guid,
        FILE_IO_PROVIDER.flags | FILE_INIT_IO_PROVIDER.flags | DISK_FILE_IO_PROVIDER.flags,
    ))
    .add_callback(move |record, schema_locator| {
        file_callback(
            record,
            schema_locator,
            &file_event_sender,
            &callback_file_paths,
            &file_process_paths,
        )
    })
    .build();
    let network_event_sender = event_sender.clone();
    let network_process_paths = process_paths.clone();
    let network_provider = Provider::kernel(&TCP_IP_PROVIDER)
        .add_callback(move |record, schema_locator| {
            network_callback(
                record,
                schema_locator,
                &network_event_sender,
                &network_process_paths,
                "tcp",
            )
        })
        .build();
    let udp_ip_provider =
        KernelProvider::new("bf3a50c5-a9c9-4988-a005-2df0b7c80f80".into(), 0x0001_0000);
    let udp_event_sender = event_sender.clone();
    let udp_process_paths = process_paths.clone();
    let udp_provider = Provider::kernel(&udp_ip_provider)
        .add_callback(move |record, schema_locator| {
            network_callback(
                record,
                schema_locator,
                &udp_event_sender,
                &udp_process_paths,
                "udp",
            )
        })
        .build();
    let file_trace = KernelTrace::new()
        .named(String::from("SentinelForgeWindowsKernel"))
        .enable(file_provider)
        .enable(network_provider)
        .enable(udp_provider)
        .start_and_process()
        .map_err(|error| format!("start Windows kernel file/network trace: {error:?}"))?;

    // Kernel process starts need the Process keyword and an elevated trace session.
    let process_event_sender = event_sender.clone();
    let process_event_paths = process_paths.clone();
    let provider = Provider::by_guid(KERNEL_PROCESS_PROVIDER)
        .any(PROCESS_KEYWORD)
        .add_callback(move |record, schema_locator| {
            process_callback(
                record,
                schema_locator,
                &process_event_sender,
                &process_event_paths,
            )
        })
        .build();
    // Enabling the provider is harmless on systems without the optional driver.
    let image_sender = event_sender.clone();
    let image_provider = Provider::by_guid(IMAGE_PROVIDER)
        .any(1)
        .add_callback(move |record, schemas| {
            if record.event_name() != "KernelImageLoad" {
                return;
            }
            let Ok(schema) = schemas.event_schema(record) else {
                return;
            };
            let parser = Parser::create(record, &schema);
            let Ok(path) = parser.try_parse::<String>("Path") else {
                return;
            };
            let truncated = parser.try_parse::<u32>("Truncated").unwrap_or(1) != 0;
            if let Some(json) = kernel_image_event(HOST.get().unwrap(), &path, truncated) {
                let _ = image_sender.try_send(json);
            }
        })
        .build();
    let trace = UserTrace::new()
        .named(String::from("SentinelForgeWindowsProcess"))
        .enable(provider)
        .enable(image_provider)
        .start_and_process()
        .map_err(|error| format!("start Windows process ETW trace: {error:?}"))?;

    eprintln!("SentinelForge Windows ETW process sensor is running");
    let authentication_listener = crate::windows_auth::start_listener(
        event_sender.clone(),
        HOST.get().expect("host identity was initialized").clone(),
        running.clone(),
    );
    let host = HOST.get().unwrap();
    event_sender.ready(&host.host_id, &host.agent_version);
    on_ready();
    while running.load(Ordering::SeqCst) {
        if publisher.is_finished() {
            running.store(false, Ordering::Release);
            return Err("telemetry delivery worker stopped".into());
        }
        thread::sleep(Duration::from_millis(250));
    }
    trace
        .stop()
        .map_err(|error| format!("stop Windows process ETW trace: {error:?}"))?;
    file_trace
        .stop()
        .map_err(|error| format!("stop Windows kernel trace: {error:?}"))?;
    authentication_listener
        .join()
        .map_err(|_| io::Error::other("Windows authentication listener panicked"))?;
    drop(event_sender);
    publisher
        .join()
        .map_err(|_| io::Error::other("gateway event publisher thread panicked"))?;
    Ok(())
}

fn kernel_image_event(host: &Host, path: &str, truncated: bool) -> Option<String> {
    let mut random = [0; 16];
    getrandom::fill(&mut random).ok()?;
    let name = path
        .rsplit(['\\', '/'])
        .next()
        .filter(|n| !n.is_empty())
        .unwrap_or("unknown");
    Some(serde_json::json!({
        "schema_version":SCHEMA_VERSION, "event_id":uuid_v4_from_random(random),
        "timestamp":wall_clock_timestamp()?, "host":host,
        "category":"service","action":"driver_load",
        "service":{"name":name,"state":"loaded","executable_path":path,"path_truncated":truncated},
        "raw":{"source":"ETW","provider":"SentinelForge-Kernel-Image"}
    }).to_string())
}

#[test]
fn kernel_image_load_keeps_device_path_and_provider() {
    let host = Host {
        host_id: "lab".into(),
        os: "windows".into(),
        os_version: "test".into(),
        agent_version: "test".into(),
    };
    let path = r"\SystemRoot\System32\drivers\test.sys";
    let event: serde_json::Value =
        serde_json::from_str(&kernel_image_event(&host, path, false).unwrap()).unwrap();
    assert_eq!(event["service"]["name"], "test.sys");
    assert_eq!(event["service"]["executable_path"], path);
    assert_eq!(event["raw"]["provider"], "SentinelForge-Kernel-Image");
    assert_eq!(event["action"], "driver_load");
}

fn process_callback(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
    event_sender: &EventSender,
    process_paths: &Arc<Mutex<HashMap<u32, String>>>,
) {
    if record.event_id() != PROCESS_START_EVENT_ID {
        return;
    }
    let Ok(schema) = schema_locator.event_schema(record) else {
        return;
    };
    let parser = Parser::create(record, &schema);
    let Ok(pid) = parser
        .try_parse::<u32>("ProcessID")
        .or_else(|_| parser.try_parse::<u32>("ProcessId"))
    else {
        return;
    };
    let Ok(path) = parser
        .try_parse::<String>("ImageName")
        .or_else(|_| parser.try_parse::<String>("ImageFileName"))
    else {
        return;
    };
    if let Ok(mut paths) = process_paths.lock() {
        if !paths.contains_key(&pid) && paths.len() >= PROCESS_PATH_CAPACITY {
            if let Some(oldest_pid) = paths.keys().next().copied() {
                paths.remove(&oldest_pid);
            }
        }
        paths.insert(pid, path.clone());
    }

    let command_line = parser
        .try_parse::<String>("CommandLine")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| path.clone());
    let parent = parser
        .try_parse::<u32>("ParentProcessID")
        .or_else(|_| parser.try_parse::<u32>("ParentId"))
        .ok()
        .filter(|parent_pid| *parent_pid != 0)
        .map(|pid| ProcessReference {
            pid: u64::from(pid),
            name: String::new(),
            path: String::new(),
        });

    let Some(timestamp) = wall_clock_timestamp() else {
        return;
    };
    let mut random_bytes = [0_u8; 16];
    if getrandom::fill(&mut random_bytes).is_err() {
        return;
    }
    let Some(host) = HOST.get() else { return };
    let event = ProcessStart::from_observation(
        uuid_v4_from_random(random_bytes),
        timestamp,
        host.clone(),
        pid,
        None,
        &path,
        &command_line,
        parent,
        SOURCE,
        PROVIDER_NAME,
    );
    match event.to_json() {
        Ok(json) => match event_sender.try_send(json) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => eprintln!(
                "Windows telemetry queue is full; dropping process event {}",
                event.event_id
            ),
            Err(TrySendError::Disconnected(_)) => eprintln!(
                "gateway publisher stopped; dropping process event {}",
                event.event_id
            ),
        },
        Err(error) => eprintln!("could not serialize ETW process event: {error}"),
    }
}

fn file_callback(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
    event_sender: &EventSender,
    file_paths: &Arc<Mutex<HashMap<usize, String>>>,
    process_paths: &Arc<Mutex<HashMap<u32, String>>>,
) {
    // Classic kernel events identify the operation by opcode, unlike the
    // manifest-based Kernel-Process provider above.
    let event_id = u16::from(record.opcode());
    if record.process_id() == std::process::id()
        || !matches!(
            event_id,
            FILE_CREATE_EVENT_ID
                | FILE_DELETE_EVENT_ID
                | FILE_CLOSE_EVENT_ID
                | FILE_WRITE_EVENT_ID
                | 64
        )
    {
        return;
    }
    let Ok(schema) = schema_locator.event_schema(record) else {
        return;
    };
    let parser = Parser::create(record, &schema);
    if event_id == FILE_CLOSE_EVENT_ID {
        if let Ok(object) = parser.try_parse::<Pointer>("FileObject")
            && let Ok(mut paths) = file_paths.lock()
        {
            paths.remove(&*object);
        }
        return;
    }
    let (action, path, bytes_written) = match event_id {
        FILE_CREATE_EVENT_ID | FILE_DELETE_EVENT_ID | 64 => {
            let action = if event_id == FILE_CREATE_EVENT_ID {
                "create"
            } else {
                "delete"
            };
            let Ok(path) = parser.try_parse::<String>(if event_id == 64 {
                "OpenPath"
            } else {
                "FileName"
            }) else {
                return;
            };
            if event_id != FILE_DELETE_EVENT_ID
                && let Ok(object) = parser.try_parse::<Pointer>("FileObject")
                && let Ok(mut paths) = file_paths.lock()
            {
                if paths.len() >= FILE_OBJECT_PATH_CAPACITY {
                    if let Some(oldest_object) = paths.keys().next().copied() {
                        paths.remove(&oldest_object);
                    }
                }
                paths.insert(*object, path.clone());
            }
            // FileIo/Create includes opens of existing files. Only use it to
            // associate subsequent writes with a path.
            if event_id == 64 {
                return;
            }
            (action, path, None)
        }
        FILE_WRITE_EVENT_ID => {
            let (Ok(object), Ok(size)) = (
                parser.try_parse::<Pointer>("FileObject"),
                parser.try_parse::<u32>("IoSize"),
            ) else {
                return;
            };
            let Ok(paths) = file_paths.lock() else { return };
            let Some(path) = paths.get(&*object).cloned() else {
                return;
            };
            ("write", path, (size > 0).then_some(u64::from(size)))
        }
        _ => return,
    };
    if path.trim().is_empty() {
        return;
    }
    let Some(timestamp) = wall_clock_timestamp() else {
        return;
    };
    let mut random_bytes = [0_u8; 16];
    if getrandom::fill(&mut random_bytes).is_err() {
        return;
    }
    let Some(host) = HOST.get() else { return };
    let event = FileEvent {
        event_id: uuid_v4_from_random(random_bytes),
        correlation_id: None,
        timestamp,
        host: host.clone(),
        category: "file",
        action: action.into(),
        user: None,
        file: FileDetails {
            path,
            file_type: String::new(),
            hash: None,
            size_bytes: None,
            flags: 0,
            bytes_written,
            process: process_reference(record.process_id(), process_paths),
        },
        raw: RawSource {
            source: "ETW".into(),
            provider: FILE_PROVIDER_NAME.into(),
        },
        schema_version: SCHEMA_VERSION.into(),
    };
    match event.to_json() {
        Ok(json) => match event_sender.try_send(json) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => eprintln!(
                "Windows telemetry queue is full; dropping file {action} event {}",
                event.event_id
            ),
            Err(TrySendError::Disconnected(_)) => eprintln!(
                "gateway publisher stopped; dropping file {action} event {}",
                event.event_id
            ),
        },
        Err(error) => eprintln!("could not serialize ETW file event: {error}"),
    }
}

fn network_callback(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
    event_sender: &EventSender,
    process_paths: &Arc<Mutex<HashMap<u32, String>>>,
    protocol: &str,
) {
    let (action, direction, provider) = match (protocol, u16::from(record.opcode())) {
        ("tcp", TCP_CONNECT_IPV4_EVENT_ID | TCP_CONNECT_IPV6_EVENT_ID) => {
            ("connect", "outbound", NETWORK_PROVIDER_NAME)
        }
        ("tcp", TCP_ACCEPT_IPV4_EVENT_ID | TCP_ACCEPT_IPV6_EVENT_ID) => {
            ("accept", "inbound", NETWORK_PROVIDER_NAME)
        }
        ("udp", UDP_SEND_IPV4_EVENT_ID | UDP_SEND_IPV6_EVENT_ID) => {
            ("send", "outbound", UDP_PROVIDER_NAME)
        }
        ("udp", UDP_RECEIVE_IPV4_EVENT_ID | UDP_RECEIVE_IPV6_EVENT_ID) => {
            ("receive", "inbound", UDP_PROVIDER_NAME)
        }
        _ => return,
    };
    let Ok(schema) = schema_locator.event_schema(record) else {
        return;
    };
    let parser = Parser::create(record, &schema);
    let (Ok(local_address), Ok(remote_address), Ok(local_port), Ok(remote_port)) = (
        parser.try_parse::<IpAddr>("saddr"),
        parser.try_parse::<IpAddr>("daddr"),
        parser.try_parse::<u16>("sport"),
        parser.try_parse::<u16>("dport"),
    ) else {
        return;
    };
    let process_id = parser
        .try_parse::<u32>("PID")
        .unwrap_or_else(|_| record.process_id());
    if process_id == std::process::id() {
        return;
    }
    let (local_port, remote_port) = (u16::from_be(local_port), u16::from_be(remote_port));
    let (local_address, remote_address, local_port, remote_port) = if direction == "inbound" {
        (remote_address, local_address, remote_port, local_port)
    } else {
        (local_address, remote_address, local_port, remote_port)
    };
    let Some(timestamp) = wall_clock_timestamp() else {
        return;
    };
    let mut random_bytes = [0_u8; 16];
    if getrandom::fill(&mut random_bytes).is_err() {
        return;
    }
    let Some(host) = HOST.get() else { return };
    let event = NetworkConnect {
        event_id: uuid_v4_from_random(random_bytes),
        timestamp,
        host: host.clone(),
        category: "network",
        action: action.into(),
        user: None,
        network: NetworkDetails {
            protocol: protocol.into(),
            direction: direction.into(),
            local_address: local_address.to_string(),
            local_port: u32::from(local_port),
            remote_address: remote_address.to_string(),
            remote_port: u32::from(remote_port),
            process: process_reference(process_id, process_paths),
        },
        raw: RawSource {
            source: "ETW".into(),
            provider: provider.into(),
        },
        schema_version: SCHEMA_VERSION.into(),
    };
    match event.to_json() {
        Ok(json) => match event_sender.try_send(json) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => eprintln!(
                "Windows telemetry queue is full; dropping TCP connection event {}",
                event.event_id
            ),
            Err(TrySendError::Disconnected(_)) => eprintln!(
                "gateway publisher stopped; dropping TCP connection event {}",
                event.event_id
            ),
        },
        Err(error) => eprintln!("could not serialize ETW network event: {error}"),
    }
}

fn process_reference(
    process_id: u32,
    process_paths: &Arc<Mutex<HashMap<u32, String>>>,
) -> Option<ProcessReference> {
    if process_id == 0 {
        return None;
    }
    let path = process_paths.lock().ok()?.get(&process_id)?.clone();
    let name = path
        .rsplit(['\\', '/'])
        .next()
        .filter(|name| !name.is_empty())?
        .to_owned();
    Some(ProcessReference {
        pid: u64::from(process_id),
        name,
        path,
    })
}

fn wall_clock_timestamp() -> Option<String> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    format_timestamp(elapsed.as_secs(), elapsed.subsec_nanos())
}

fn host_identity() -> Host {
    let host_id = env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown-windows-host".into());
    let os_version = Command::new("cmd.exe")
        .args(["/C", "ver"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .filter(|version| !version.is_empty())
        .unwrap_or_else(|| "unknown".into());
    Host {
        host_id,
        os: "windows".into(),
        os_version,
        agent_version: sentinelforge_delivery::version().into(),
    }
}
