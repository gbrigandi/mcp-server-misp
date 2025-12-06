//
// Purpose:
//
// This Rust application implements an MCP (Model Context Protocol) server that acts as a
// bridge to a MISP (Malware Information Sharing Platform) instance. It exposes various
// MISP functionalities as tools that can be invoked by MCP clients (e.g., AI models,
// automation scripts).
//
// Architecture:
// The application follows a modular design where the main MCP server delegates to
// domain-specific tool modules, promoting separation of concerns and maintainability.
//
// Core Use Cases:
// 1. Context Enrichment: Enrich IOCs with campaign attribution, threat actor context,
//    historical correlation
// 2. Threat Hunting: Proactive hunting using MISP feed data
//
// Exposed Tools:
//   Enrichment (via EnrichmentTools):
//     - search_misp_ioc: Search for IOC context in MISP
//     - get_misp_event_context: Get full event context including galaxies and attributes
//     - check_misp_warninglist: Check if IOC is on warninglists (false positive detection)
//     - get_misp_sightings: Get sighting history for an IOC
//
//   Hunting (via HuntingTools):
//     - get_misp_iocs_by_type: Extract IOCs by type (IP, hash, domain, etc.)
//     - search_misp_by_tag: Search attributes by tag
//     - get_misp_recent_iocs: Get recent IOCs within a time window
//     - get_misp_threat_actor_iocs: Get IOCs attributed to a specific threat actor
//     - list_misp_galaxies: List available threat intelligence galaxies
//
// Configuration:
// The server requires the following environment variables:
// - MISP_URL: Base URL of the MISP instance (e.g., https://localhost)
// - MISP_API_KEY: API key for MISP authentication
// - MISP_VERIFY_SSL: Set to "true" to enable SSL verification (default: false)

use clap::Parser;
use dotenv::dotenv;
#[cfg(feature = "http")]
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Implementation, ProtocolVersion, ServerCapabilities, ServerInfo},
    tool, tool_handler, tool_router,
    transport::stdio,
    ErrorData as McpError, ServerHandler, ServiceExt,
};
use std::env;
use std::sync::Arc;

use misp_client::MispClientFactory;

mod tools;
use tools::enrichment::{
    CheckWarninglistParams, EnrichmentTools, GetEventContextParams, GetSightingsParams,
    SearchIocParams,
};
use tools::hunting::{
    GetIocsByTypeParams, GetRecentIocsParams, GetThreatActorIocsParams, HuntingTools,
    ListGalaxiesParams, SearchByTagParams,
};

#[derive(Parser, Debug)]
#[command(name = "mcp-server-misp")]
#[command(about = "MISP Threat Intelligence MCP Server")]
struct Args {
    /// Transport mode: stdio or http
    #[arg(long, default_value = "stdio")]
    transport: String,

    /// HTTP server bind address (only for http transport)
    #[arg(long, default_value = "127.0.0.1")]
    host: String,

    /// HTTP server port (only for http transport)
    #[arg(long, default_value = "8080")]
    port: u16,
}

#[derive(Clone)]
struct MispToolsServer {
    enrichment_tools: EnrichmentTools,
    hunting_tools: HuntingTools,
    tool_router: ToolRouter<Self>,
}

impl MispToolsServer {
    fn new() -> Result<Self, anyhow::Error> {
        dotenv().ok();

        let base_url = env::var("MISP_URL").unwrap_or_else(|_| "https://localhost".to_string());
        let api_key = env::var("MISP_API_KEY").expect("MISP_API_KEY environment variable required");
        let verify_ssl = env::var("MISP_VERIFY_SSL")
            .unwrap_or_else(|_| "false".to_string())
            .parse()
            .unwrap_or(false);

        let misp = MispClientFactory::builder()
            .base_url(&base_url)
            .api_key(&api_key)
            .verify_ssl(verify_ssl)
            .build();

        let misp_arc = Arc::new(misp);

        let enrichment_tools = EnrichmentTools::new(misp_arc.clone());
        let hunting_tools = HuntingTools::new(misp_arc);

        Ok(Self {
            enrichment_tools,
            hunting_tools,
            tool_router: Self::tool_router(),
        })
    }
}

#[tool_router]
impl MispToolsServer {
    // ==================== Enrichment Tools ====================

    #[tool(
        name = "search_misp_ioc",
        description = "Search for an IOC (Indicator of Compromise) in MISP. Returns matching attributes with event context, tags, and comments. Use this to check if an IP, domain, hash, URL, or other indicator is known in your threat intelligence."
    )]
    async fn search_misp_ioc(
        &self,
        Parameters(params): Parameters<SearchIocParams>,
    ) -> Result<CallToolResult, McpError> {
        self.enrichment_tools.search_misp_ioc(params).await
    }

    #[tool(
        name = "get_misp_event_context",
        description = "Get full context for a MISP event by ID. Returns event details including threat level, analysis status, tags, galaxies (threat actors, malware, MITRE ATT&CK), and key attributes. Use this to understand the full campaign or incident context around an IOC."
    )]
    async fn get_misp_event_context(
        &self,
        Parameters(params): Parameters<GetEventContextParams>,
    ) -> Result<CallToolResult, McpError> {
        self.enrichment_tools.get_event_context(params).await
    }

    #[tool(
        name = "check_misp_warninglist",
        description = "Check if a value is on MISP warninglists for false positive detection. Warninglists contain known benign items like CDN IPs, common domains, etc. Use this to reduce false positives before escalating an IOC."
    )]
    async fn check_misp_warninglist(
        &self,
        Parameters(params): Parameters<CheckWarninglistParams>,
    ) -> Result<CallToolResult, McpError> {
        self.enrichment_tools.check_warninglist(params).await
    }

    #[tool(
        name = "get_misp_sightings",
        description = "Get sighting history for an IOC. Sightings track how often an indicator has been observed across organizations. Returns positive/negative counts and helps assess IOC prevalence."
    )]
    async fn get_misp_sightings(
        &self,
        Parameters(params): Parameters<GetSightingsParams>,
    ) -> Result<CallToolResult, McpError> {
        self.enrichment_tools.get_sightings(params).await
    }

    // ==================== Hunting Tools ====================

    #[tool(
        name = "get_misp_iocs_by_type",
        description = "Extract IOCs by attribute type for threat hunting. Common types: ip-dst, ip-src, domain, md5, sha256, sha1, url, email-src. Optionally filter by to_ids flag for detection-worthy indicators."
    )]
    async fn get_misp_iocs_by_type(
        &self,
        Parameters(params): Parameters<GetIocsByTypeParams>,
    ) -> Result<CallToolResult, McpError> {
        self.hunting_tools.get_iocs_by_type(params).await
    }

    #[tool(
        name = "search_misp_by_tag",
        description = "Search MISP attributes by tag. Common tags: tlp:red, tlp:amber, malware:emotet, threat-actor:apt28, mitre-attack patterns. Use this for targeted hunting based on threat categorization."
    )]
    async fn search_misp_by_tag(
        &self,
        Parameters(params): Parameters<SearchByTagParams>,
    ) -> Result<CallToolResult, McpError> {
        self.hunting_tools.search_by_tag(params).await
    }

    #[tool(
        name = "get_misp_recent_iocs",
        description = "Get IOCs added to MISP within a time window. Useful for proactive threat hunting with fresh intelligence. Time formats: 1d, 7d, 30d, 1h, etc."
    )]
    async fn get_misp_recent_iocs(
        &self,
        Parameters(params): Parameters<GetRecentIocsParams>,
    ) -> Result<CallToolResult, McpError> {
        self.hunting_tools.get_recent_iocs(params).await
    }

    #[tool(
        name = "get_misp_threat_actor_iocs",
        description = "Get IOCs attributed to a specific threat actor from MISP galaxy data. Use threat actor names like APT28, Lazarus, FIN7, etc."
    )]
    async fn get_misp_threat_actor_iocs(
        &self,
        Parameters(params): Parameters<GetThreatActorIocsParams>,
    ) -> Result<CallToolResult, McpError> {
        self.hunting_tools.get_threat_actor_iocs(params).await
    }

    #[tool(
        name = "list_misp_galaxies",
        description = "List available MISP galaxies (threat intelligence taxonomies). Galaxies include threat-actor, mitre-attack-pattern, malware, tool, sector, etc. Use this to explore available threat intelligence categories."
    )]
    async fn list_misp_galaxies(
        &self,
        Parameters(params): Parameters<ListGalaxiesParams>,
    ) -> Result<CallToolResult, McpError> {
        self.hunting_tools.list_galaxies(params).await
    }
}

#[tool_handler]
impl ServerHandler for MispToolsServer {
    fn get_info(&self) -> ServerInfo {
        ServerInfo {
            protocol_version: ProtocolVersion::V_2025_06_18,
            server_info: Implementation {
                name: env!("CARGO_PKG_NAME").to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                ..Default::default()
            },
            instructions: Some(
                "This server provides tools to interact with a MISP threat intelligence platform.\n\n\
                Core Use Cases:\n\
                1. IOC Enrichment: Search for IOCs, get event context, check warninglists, view sightings\n\
                2. Threat Hunting: Extract IOCs by type, search by tags, get recent indicators, \
                   hunt by threat actor\n\n\
                Available Tools:\n\n\
                ENRICHMENT:\n\
                - 'search_misp_ioc': Search for an IOC value (IP, domain, hash, etc.)\n\
                - 'get_misp_event_context': Get full context for an event by ID\n\
                - 'check_misp_warninglist': Check if value is on warninglists (false positive check)\n\
                - 'get_misp_sightings': Get sighting counts for an IOC\n\n\
                HUNTING:\n\
                - 'get_misp_iocs_by_type': Extract IOCs by type (ip-dst, domain, md5, sha256, etc.)\n\
                - 'search_misp_by_tag': Search by tag (tlp:red, malware:emotet, etc.)\n\
                - 'get_misp_recent_iocs': Get IOCs from a time window (1d, 7d, 30d)\n\
                - 'get_misp_threat_actor_iocs': Get IOCs for a threat actor (APT28, Lazarus, etc.)\n\
                - 'list_misp_galaxies': List threat intelligence taxonomies"
                    .to_string(),
            ),
            capabilities: ServerCapabilities::builder()
                .enable_tools()
                .build(),
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive(tracing::Level::DEBUG.into()),
        )
        .with_writer(std::io::stderr)
        .init();

    tracing::info!("Starting MISP MCP Server...");

    match args.transport.as_str() {
        "stdio" => {
            tracing::info!("Using stdio transport");
            let server = MispToolsServer::new().expect("Error initializing MISP tools server");
            let service = server.serve(stdio()).await.inspect_err(|e| {
                tracing::error!("serving error: {:?}", e);
            })?;
            service.waiting().await?;
        }
        #[cfg(feature = "http")]
        "http" => {
            use axum::Router;

            tracing::info!("Starting HTTP server on {}:{}", args.host, args.port);
            let addr = format!("{}:{}", args.host, args.port);

            let service = StreamableHttpService::new(
                || Ok(MispToolsServer::new().expect("Error initializing MISP tools server")),
                Arc::new(LocalSessionManager::default()),
                StreamableHttpServerConfig::default(),
            );

            let router = Router::new().nest_service("/mcp", service);
            let tcp_listener = tokio::net::TcpListener::bind(&addr).await?;

            tracing::info!("Listening on http://{}/mcp", addr);

            axum::serve(tcp_listener, router)
                .with_graceful_shutdown(async {
                    tokio::signal::ctrl_c().await.unwrap();
                    tracing::info!("Received Ctrl-C, shutting down...");
                })
                .await?;
        }
        #[cfg(not(feature = "http"))]
        "http" => {
            anyhow::bail!(
                "HTTP transport is not enabled. Rebuild with the 'http' feature: cargo build --features http"
            );
        }
        _ => {
            anyhow::bail!(
                "Unknown transport: '{}'. Use 'stdio' or 'http'",
                args.transport
            );
        }
    }

    Ok(())
}
