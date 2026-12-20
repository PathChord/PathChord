//! Only this packet forwarder runs elevated. It never opens a profile or control endpoint.
use super::*;
use pathchord_ingress::PacketDeviceError;
use std::{
    net::IpAddr,
    os::windows::process::CommandExt,
    process::{Command, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::windows::named_pipe::{ClientOptions, ServerOptions},
    sync::mpsc,
};

const MTU: usize = 1500;

fn powershell(script: &str) -> Command {
    let mut cmd = Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        script,
    ])
    .current_dir(r"C:\Windows\System32")
    .env(
        "PSModulePath",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules",
    )
    .creation_flags(0x08000000)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    cmd
}
fn run(script: &str) -> io::Result<()> {
    if powershell(script).status()?.success() {
        Ok(())
    } else {
        Err(io::Error::other("desktop network setup failed"))
    }
}
pub(super) fn preflight(capture: bool) -> io::Result<()> {
    // Do not adopt an existing or disconnected Wintun instance.
    run(r#"$ErrorActionPreference='Stop'
 if (Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -eq 'PathChord' -or $_.InterfaceDescription -eq 'PathChord' }) {exit 1}"#)?;
    if capture {
        run(r#"$ErrorActionPreference='Stop'
 if (Get-NetRoute -PolicyStore ActiveStore | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1','128.0.0.0/1','::/1','8000::/1') }) {exit 1}"#)?;
    }
    Ok(())
}
pub(super) fn routes() -> io::Result<()> {
    run(r#"$ErrorActionPreference='Stop'
 $nic=Get-NetAdapter -Name PathChord
 if (-not (Get-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress '198.18.0.1')) {exit 1}
 foreach($prefix in @('0.0.0.0/1','128.0.0.0/1','::/1','8000::/1')){
   $hop=if ($prefix.Contains(':')) {'::'} else {'0.0.0.0'}
   New-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix $prefix -NextHop $hop -RouteMetric 42 -PolicyStore ActiveStore -Confirm:$false | Out-Null
 }"#)
}

fn pipe(id: &str) -> String {
    format!(r"\\.\pipe\pathchord-tun-{id}")
}
async fn read_packet(r: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let n = usize::from(r.read_u16().await?);
    if !(20..=MTU).contains(&n) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut buf = vec![0; n];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}
async fn write_packet(w: &mut (impl AsyncWrite + Unpin), buf: &[u8]) -> io::Result<()> {
    if !(20..=MTU).contains(&buf.len()) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    w.write_u16(buf.len() as u16).await?;
    w.write_all(buf).await
}

pub async fn helper(arg: &str) -> io::Result<()> {
    if arg.len() != 65 || !arg.is_ascii() || !arg[..64].bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let capture = match &arg[64..] {
        "0" => false,
        "1" => true,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let mut stream = ClientOptions::new().open(pipe(&arg[..32]))?;
    stream.write_all(arg[32..64].as_bytes()).await?;
    if tokio::time::timeout(Duration::from_secs(5), stream.read_u8()).await?? != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let device = create(capture)?;
    stream.write_u8(1).await?;
    let (mut r, mut w) = tokio::io::split(stream);
    let upload = async {
        loop {
            let packet = read_packet(&mut r).await?;
            device
                .send_packet(&packet)
                .await
                .map_err(io::Error::other)?;
        }
    };
    let download = async {
        loop {
            let packet = device.receive_packet().await.map_err(io::Error::other)?;
            write_packet(&mut w, &packet).await?;
        }
    };
    tokio::select! {result=upload=>result,result=download=>result}
}

#[derive(Debug)]
struct Bridge {
    capture: bool,
    inbound: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    outbound: mpsc::Sender<Vec<u8>>,
}
#[async_trait::async_trait]
impl PacketDevice for Bridge {
    fn mtu(&self) -> usize {
        MTU
    }
    fn additional_address(&self) -> Option<(IpAddr, u8)> {
        self.capture.then_some((
            IpAddr::V6(std::net::Ipv6Addr::new(0xfd42, 0x7063, 0, 0, 0, 0, 0, 1)),
            64,
        ))
    }
    async fn receive_packet(&self) -> Result<Vec<u8>, PacketDeviceError> {
        self.inbound
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| PacketDeviceError::Io("adapter disconnected".into()))
    }
    async fn send_packet(&self, p: &[u8]) -> Result<(), PacketDeviceError> {
        self.outbound
            .send(p.to_vec())
            .await
            .map_err(|_| PacketDeviceError::Closed)
    }
}
pub(super) async fn launch(capture: bool) -> io::Result<Arc<dyn PacketDevice>> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| io::Error::other("randomness unavailable"))?;
    let mut token = bytes.iter().map(|v| format!("{v:02x}")).collect::<String>();
    token.push(if capture { '1' } else { '0' });
    let mut stream = ServerOptions::new()
        .reject_remote_clients(true)
        .first_pipe_instance(true)
        .max_instances(1)
        .create(pipe(&token[..32]))?;
    let mut launcher=powershell(r#"$ErrorActionPreference='Stop'
 Start-Process -FilePath $env:PC_TUN_EXE -ArgumentList '--desktop-tun-helper',$env:PC_TUN_TOKEN -WindowStyle Hidden -Verb RunAs"#)
    .env("PC_TUN_EXE",std::env::current_exe()?).env("PC_TUN_TOKEN",&token).spawn()?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(75);
    loop {
        if let Some(status) = launcher.try_wait()? {
            if !status.success() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            let _ = launcher.kill();
            let _ = launcher.wait();
            return Err(io::ErrorKind::TimedOut.into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::timeout_at(deadline, async {
        stream.connect().await?;
        let mut auth = [0u8; 32];
        stream.read_exact(&mut auth).await?;
        if auth != token.as_bytes()[32..64] {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        stream.write_u8(1).await?;
        if stream.read_u8().await? != 1 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok::<_, io::Error>(())
    })
    .await??;
    // The reactor cancels receive on every tick. Keep partial frames in a
    // dedicated task and independently drain the opposite direction.
    let (in_tx, in_rx) = mpsc::channel(128);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);
    tokio::spawn(async move {
        let (mut r, mut w) = tokio::io::split(stream);
        let incoming = async {
            while let Ok(packet) = read_packet(&mut r).await {
                if in_tx.send(packet).await.is_err() {
                    break;
                }
            }
        };
        let outgoing = async {
            while let Some(packet) = out_rx.recv().await {
                if write_packet(&mut w, &packet).await.is_err() {
                    break;
                }
            }
        };
        tokio::select! {_=incoming=>{},_=outgoing=>{},_=in_tx.closed()=>{}}
    });
    Ok(Arc::new(Bridge {
        capture,
        inbound: tokio::sync::Mutex::new(in_rx),
        outbound: out_tx,
    }))
}
