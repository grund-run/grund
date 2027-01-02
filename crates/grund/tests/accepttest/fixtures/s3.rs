use tokio::net::{TcpListener, TcpStream};

const COMPOSE_ENDPOINT: &str = "http://127.0.0.1:59010";

pub async fn s3_endpoint() -> anyhow::Result<String> {
    let Ok(upstream) = std::env::var("GRUND_ACCEPT_S3_UPSTREAM") else {
        return Ok(
            std::env::var("GRUND_ACCEPT_S3_ENDPOINT").unwrap_or_else(|_| COMPOSE_ENDPOINT.into())
        );
    };
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let upstream = upstream.clone();
            tokio::spawn(async move {
                if let Ok(mut server) = TcpStream::connect(upstream).await {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                }
            });
        }
    });
    Ok(endpoint)
}
