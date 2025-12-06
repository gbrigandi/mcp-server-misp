//! MCP Streamable HTTP transport integration tests.
//!
//! Run with: `cargo test --features http --test mcp_http_test`

#[cfg(feature = "http")]
use serde_json::{json, Value};
#[cfg(feature = "http")]
use std::net::TcpListener;
#[cfg(feature = "http")]
use std::process::{Child, Command, Stdio};
#[cfg(feature = "http")]
use std::time::Duration;
#[cfg(feature = "http")]
use tokio::time::sleep;

#[cfg(feature = "http")]
struct McpHttpServer {
    child: Child,
    base_url: String,
    #[allow(dead_code)]
    port: u16,
}

#[cfg(feature = "http")]
impl McpHttpServer {
    async fn start() -> Result<Self, Box<dyn std::error::Error>> {
        let port = pick_unused_port().unwrap_or(18080);
        let base_url = format!("http://127.0.0.1:{port}");

        let child = Command::new("cargo")
            .args([
                "run",
                "--features",
                "http",
                "--bin",
                "mcp-server-misp",
                "--",
                "--transport",
                "http",
                "--host",
                "127.0.0.1",
                "--port",
                &port.to_string(),
            ])
            .env("MISP_URL", "https://nonexistent.example.com")
            .env("MISP_API_KEY", "test-api-key")
            .env("MISP_VERIFY_SSL", "false")
            .env("RUST_LOG", "error")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;

        let server = Self {
            child,
            base_url: base_url.clone(),
            port,
        };

        let client = reqwest::Client::new();
        for i in 0..60 {
            sleep(Duration::from_millis(500)).await;

            let result = client
                .post(format!("{base_url}/mcp"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": 0,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "probe", "version": "1.0"}
                    }
                }))
                .send()
                .await;

            if matches!(result, Ok(r) if r.status().is_success()) {
                return Ok(server);
            }

            if i % 10 == 0 {
                eprintln!("waiting for server... ({}/60)", i + 1);
            }
        }

        Err("server startup timeout".into())
    }

    fn url(&self) -> &str {
        &self.base_url
    }
}

#[cfg(feature = "http")]
impl Drop for McpHttpServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(feature = "http")]
struct McpHttpClient {
    client: reqwest::Client,
    base_url: String,
    session_id: Option<String>,
}

#[cfg(feature = "http")]
impl McpHttpClient {
    fn new(base_url: &str) -> Self {
        Self {
            client: reqwest::Client::new(),
            base_url: base_url.to_string(),
            session_id: None,
        }
    }

    async fn send(&mut self, message: &Value) -> Result<Value, Box<dyn std::error::Error>> {
        let mut req = self
            .client
            .post(format!("{}/mcp", self.base_url))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream");

        if let Some(sid) = &self.session_id {
            req = req.header("Mcp-Session-Id", sid);
        }

        let response = req.json(message).send().await?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(format!("HTTP {status}: {body}").into());
        }

        if let Some(sid) = response.headers().get("Mcp-Session-Id") {
            self.session_id = Some(sid.to_str()?.to_string());
        }

        let text = response.text().await?;
        let json_str = text
            .lines()
            .filter(|l| l.starts_with("data:"))
            .map(|l| l.trim_start_matches("data:").trim())
            .find(|s| !s.is_empty())
            .ok_or_else(|| format!("no JSON in SSE: {text}"))?;

        Ok(serde_json::from_str(json_str)?)
    }

    async fn init(&mut self) -> Result<Value, Box<dyn std::error::Error>> {
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1.0"}
            }
        }))
        .await
    }

    async fn notify_initialized(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let mut req = self
            .client
            .post(format!("{}/mcp", self.base_url))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream");

        if let Some(sid) = &self.session_id {
            req = req.header("Mcp-Session-Id", sid);
        }

        req.json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .send()
        .await?;

        Ok(())
    }

    async fn list_tools(&mut self) -> Result<Value, Box<dyn std::error::Error>> {
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }))
        .await
    }
}

#[cfg(feature = "http")]
fn pick_unused_port() -> Option<u16> {
    TcpListener::bind("127.0.0.1:0")
        .ok()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port())
}

#[cfg(feature = "http")]
fn should_skip() -> bool {
    std::env::var("SKIP_HTTP_TESTS").is_ok()
}

#[cfg(feature = "http")]
mod http_tests {
    use super::*;

    #[tokio::test]
    async fn initialization() -> Result<(), Box<dyn std::error::Error>> {
        if should_skip() {
            eprintln!("skipping (SKIP_HTTP_TESTS)");
            return Ok(());
        }

        let server = McpHttpServer::start().await?;
        let mut client = McpHttpClient::new(server.url());

        let response = client.init().await?;

        assert_eq!(response["jsonrpc"], "2.0");
        assert_eq!(response["id"], 1);
        assert!(response["result"].is_object(), "got: {response:?}");
        assert!(
            response["error"].is_null(),
            "error: {:?}",
            response["error"]
        );

        let result = &response["result"];
        let version = result["protocolVersion"].as_str().unwrap();
        assert!(version.starts_with("202"), "version: {version}");
        assert!(result["capabilities"].is_object());
        assert!(result["serverInfo"]["name"].is_string());
        assert!(result["serverInfo"]["version"].is_string());
        assert!(client.session_id.is_some());

        Ok(())
    }

    #[tokio::test]
    async fn tools_list() -> Result<(), Box<dyn std::error::Error>> {
        if should_skip() {
            eprintln!("skipping (SKIP_HTTP_TESTS)");
            return Ok(());
        }

        let server = McpHttpServer::start().await?;
        let mut client = McpHttpClient::new(server.url());

        client.init().await?;
        client.notify_initialized().await?;

        let response = client.list_tools().await?;

        assert_eq!(response["jsonrpc"], "2.0");
        assert_eq!(response["id"], 2);
        assert!(response["result"].is_object(), "got: {response:?}");

        let tools = response["result"]["tools"].as_array().unwrap();
        assert!(!tools.is_empty());

        for tool in tools {
            assert!(tool["name"].is_string());
            assert!(tool["description"].is_string());
            assert!(tool["inputSchema"].is_object());
        }

        Ok(())
    }

    #[tokio::test]
    async fn session_management() -> Result<(), Box<dyn std::error::Error>> {
        if should_skip() {
            eprintln!("skipping (SKIP_HTTP_TESTS)");
            return Ok(());
        }

        let server = McpHttpServer::start().await?;
        let mut client = McpHttpClient::new(server.url());

        client.init().await?;
        assert!(client.session_id.is_some());

        client.notify_initialized().await?;

        let response = client.list_tools().await?;
        assert!(response["result"].is_object());

        Ok(())
    }

    #[tokio::test]
    async fn multiple_requests() -> Result<(), Box<dyn std::error::Error>> {
        if should_skip() {
            eprintln!("skipping (SKIP_HTTP_TESTS)");
            return Ok(());
        }

        let server = McpHttpServer::start().await?;
        let mut client = McpHttpClient::new(server.url());

        client.init().await?;
        client.notify_initialized().await?;

        for i in 0..3 {
            let response = client
                .send(&json!({
                    "jsonrpc": "2.0",
                    "id": 10 + i,
                    "method": "tools/list",
                    "params": {}
                }))
                .await?;
            assert_eq!(response["id"], 10 + i);
            assert!(response["result"].is_object());
        }

        Ok(())
    }

    #[tokio::test]
    async fn content_type_headers() -> Result<(), Box<dyn std::error::Error>> {
        if should_skip() {
            eprintln!("skipping (SKIP_HTTP_TESTS)");
            return Ok(());
        }

        let server = McpHttpServer::start().await?;
        let client = reqwest::Client::new();

        let response = client
            .post(format!("{}/mcp", server.url()))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1.0"}
                }
            }))
            .send()
            .await?;

        assert!(
            response.status().is_success(),
            "status: {}",
            response.status()
        );

        Ok(())
    }
}
