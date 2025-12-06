//! MCP stdio transport integration tests.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;
use tokio::time::sleep;

struct McpStdioClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl McpStdioClient {
    fn start() -> Result<Self, Box<dyn std::error::Error>> {
        let mut child = Command::new("cargo")
            .args(["run", "--bin", "mcp-server-misp"])
            .env("MISP_URL", "https://nonexistent.example.com")
            .env("MISP_API_KEY", "test-api-key")
            .env("MISP_VERIFY_SSL", "false")
            .env("RUST_LOG", "error")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;

        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());

        Ok(Self {
            child,
            stdin,
            stdout,
        })
    }

    fn send(&mut self, message: &Value) -> Result<(), Box<dyn std::error::Error>> {
        writeln!(self.stdin, "{}", serde_json::to_string(message)?)?;
        self.stdin.flush()?;
        Ok(())
    }

    fn recv(&mut self) -> Result<Value, Box<dyn std::error::Error>> {
        let mut line = String::new();
        self.stdout.read_line(&mut line)?;
        Ok(serde_json::from_str(line.trim())?)
    }

    fn request(&mut self, message: &Value) -> Result<Value, Box<dyn std::error::Error>> {
        self.send(message)?;
        self.recv()
    }

    fn init(&mut self) -> Result<Value, Box<dyn std::error::Error>> {
        self.request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1.0"}
            }
        }))
    }

    fn notify_initialized(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        self.send(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
    }
}

impl Drop for McpStdioClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test]
async fn initialization() -> Result<(), Box<dyn std::error::Error>> {
    let mut client = McpStdioClient::start()?;
    sleep(Duration::from_millis(500)).await;

    let response = client.init()?;

    assert_eq!(response["jsonrpc"], "2.0");
    assert_eq!(response["id"], 1);
    assert!(response["result"].is_object());
    assert!(response["error"].is_null());

    let result = &response["result"];
    let version = result["protocolVersion"].as_str().unwrap();
    assert!(
        version.starts_with("202"),
        "unexpected protocol version: {version}"
    );
    assert!(result["capabilities"].is_object());
    assert!(result["serverInfo"]["name"].is_string());
    assert!(result["serverInfo"]["version"].is_string());

    Ok(())
}

#[tokio::test]
async fn tools_list() -> Result<(), Box<dyn std::error::Error>> {
    let mut client = McpStdioClient::start()?;
    sleep(Duration::from_millis(500)).await;

    client.init()?;
    client.notify_initialized()?;

    let response = client.request(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    }))?;

    assert_eq!(response["jsonrpc"], "2.0");
    assert_eq!(response["id"], 2);

    let tools = response["result"]["tools"].as_array().unwrap();
    assert!(!tools.is_empty());

    for tool in tools {
        assert!(tool["name"].is_string());
        assert!(tool["description"].is_string());
        assert!(tool["inputSchema"].is_object());
    }

    let names: Vec<_> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    let expected = [
        "search_misp_ioc",
        "get_misp_event_context",
        "check_misp_warninglist",
        "get_misp_sightings",
        "get_misp_iocs_by_type",
        "search_misp_by_tag",
        "get_misp_recent_iocs",
        "get_misp_threat_actor_iocs",
        "list_misp_galaxies",
    ];
    for name in expected {
        assert!(names.contains(&name), "missing tool: {name}");
    }

    Ok(())
}

#[tokio::test]
async fn unsupported_method() -> Result<(), Box<dyn std::error::Error>> {
    let mut client = McpStdioClient::start()?;
    sleep(Duration::from_millis(500)).await;

    client.init()?;
    client.notify_initialized()?;

    client.send(&json!({
        "jsonrpc": "2.0",
        "method": "unsupported/method"
    }))?;
    sleep(Duration::from_millis(100)).await;

    let response = client.request(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    }))?;
    assert!(response["result"].is_object());

    Ok(())
}

#[tokio::test]
async fn concurrent_requests() -> Result<(), Box<dyn std::error::Error>> {
    let mut client = McpStdioClient::start()?;
    sleep(Duration::from_millis(500)).await;

    client.init()?;
    client.notify_initialized()?;

    client.send(&json!({"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}}))?;
    client.send(&json!({"jsonrpc": "2.0", "id": 20, "method": "tools/list", "params": {}}))?;

    let r1 = client.recv()?;
    let r2 = client.recv()?;

    let ids = [r1["id"].as_i64().unwrap(), r2["id"].as_i64().unwrap()];
    assert!(ids.contains(&10));
    assert!(ids.contains(&20));

    Ok(())
}
