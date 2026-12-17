//! SOCKS5 CONNECT with no authentication. UDP is handled by TUN.
use super::{connect, ConnectError, Remote, HANDSHAKE_TIMEOUT};
use crate::routing::{Router, Routing};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    rc::Rc,
};
use tokio::{
    io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

pub(super) async fn serve<R: Router>(
    routing: Rc<Routing<R>>,
    mut client: TcpStream,
) -> io::Result<()> {
    let Some(mut remote) = timeout(HANDSHAKE_TIMEOUT, handshake(&routing, &mut client)).await??
    else {
        return Ok(());
    };
    copy_bidirectional(&mut client, &mut remote).await?;
    Ok(())
}

async fn handshake<R: Router>(
    routing: &Routing<R>,
    client: &mut TcpStream,
) -> io::Result<Option<Remote>> {
    if client.read_u8().await? != 5 {
        return Ok(None);
    }
    let count = client.read_u8().await? as usize;
    let mut methods = [0; 255];
    client.read_exact(&mut methods[..count]).await?;
    if !methods[..count].contains(&0) {
        client.write_all(&[5, 0xff]).await?;
        return Ok(None);
    }
    client.write_all(&[5, 0]).await?;
    let mut request = [0; 4];
    client.read_exact(&mut request).await?;
    let kind = match request {
        [5, 1, 0, kind] => kind,
        [5, _, 0, _] => return reject(client, 7).await,
        _ => return reject(client, 1).await,
    };
    let host = match kind {
        1 => Ipv4Addr::from(client.read_u32().await?).to_string(),
        4 => Ipv6Addr::from(client.read_u128().await?).to_string(),
        3 => {
            let mut name = vec![0; client.read_u8().await? as usize];
            client.read_exact(&mut name).await?;
            let Ok(name) = String::from_utf8(name) else {
                return reject(client, 8).await;
            };
            name
        }
        _ => return reject(client, 8).await,
    };
    let port = client.read_u16().await?;
    match connect(routing, host, port).await {
        Ok(remote) => {
            client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            Ok(Some(remote))
        }
        Err(ConnectError::Rejected) => reject(client, 2).await,
        Err(ConnectError::Invalid) => reject(client, 8).await,
        Err(ConnectError::Failed) => reject(client, 1).await,
    }
}

async fn reject(client: &mut TcpStream, status: u8) -> io::Result<Option<Remote>> {
    client
        .write_all(&[5, status, 0, 1, 0, 0, 0, 0, 0, 0])
        .await?;
    Ok(None)
}
