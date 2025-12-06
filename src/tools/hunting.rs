use rmcp::{model::CallToolResult, ErrorData as McpError};
use std::sync::Arc;

use misp_client::{AttributeSearchQuery, MispClientFactory};

use super::ToolModule;

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct GetIocsByTypeParams {
    #[schemars(
        description = "The attribute type to search for (e.g., ip-dst, ip-src, domain, md5, sha256, sha1, url, email)"
    )]
    pub attr_type: String,
    #[schemars(description = "Only return IOCs with to_ids=true (suitable for detection)")]
    pub to_ids: Option<bool>,
    #[schemars(description = "Maximum number of IOCs to return (default: 100)")]
    pub limit: Option<u32>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct SearchByTagParams {
    #[schemars(
        description = "The tag to search for (e.g., tlp:red, malware:emotet, threat-actor:apt28)"
    )]
    pub tag: String,
    #[schemars(description = "Maximum number of results to return (default: 50)")]
    pub limit: Option<u32>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct GetRecentIocsParams {
    #[schemars(description = "Time window for recent IOCs (e.g., 1d, 7d, 30d, 1h)")]
    pub last: Option<String>,
    #[schemars(description = "Only return IOCs with to_ids=true")]
    pub to_ids: Option<bool>,
    #[schemars(description = "Maximum number of IOCs to return (default: 100)")]
    pub limit: Option<u32>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct GetThreatActorIocsParams {
    #[schemars(description = "Name of the threat actor (e.g., APT28, Lazarus, FIN7)")]
    pub threat_actor: String,
    #[schemars(description = "Maximum number of IOCs to return (default: 100)")]
    pub limit: Option<u32>,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct ListGalaxiesParams {
    #[schemars(
        description = "Filter by galaxy type (e.g., threat-actor, mitre-attack-pattern, malware)"
    )]
    pub galaxy_type: Option<String>,
}

#[derive(Clone)]
pub struct HuntingTools {
    misp: Arc<MispClientFactory>,
}

impl HuntingTools {
    pub fn new(misp: Arc<MispClientFactory>) -> Self {
        Self { misp }
    }

    pub async fn get_iocs_by_type(
        &self,
        params: GetIocsByTypeParams,
    ) -> Result<CallToolResult, McpError> {
        let limit = params.limit.unwrap_or(100);
        tracing::info!(attr_type = %params.attr_type, to_ids = ?params.to_ids, limit = %limit, "Hunting IOCs by type");

        let mut query = AttributeSearchQuery::new()
            .attr_type(&params.attr_type)
            .limit(limit);

        if let Some(to_ids) = params.to_ids {
            query = query.to_ids(to_ids);
        }

        match self.misp.attributes().search(query).await {
            Ok(attrs) => {
                if attrs.is_empty() {
                    return Self::not_found_result(&format!("IOCs of type '{}'", params.attr_type));
                }

                let mut text = format!(
                    "Found {} {} IOC(s){}:\n",
                    attrs.len(),
                    params.attr_type,
                    if params.to_ids.unwrap_or(false) {
                        " (to_ids=true)"
                    } else {
                        ""
                    }
                );

                for attr in &attrs {
                    text.push_str(&format!("\n{} (Event: {})", attr.value, attr.event_id));
                }

                Self::success_result(vec![rmcp::model::Content::text(text)])
            }
            Err(e) => {
                let err_msg = Self::format_error("Attributes", "hunting by type", &e);
                tracing::error!("{}", err_msg);
                Self::error_result(err_msg)
            }
        }
    }

    pub async fn search_by_tag(
        &self,
        params: SearchByTagParams,
    ) -> Result<CallToolResult, McpError> {
        let limit = params.limit.unwrap_or(50);
        tracing::info!(tag = %params.tag, limit = %limit, "Searching MISP by tag");

        let query = AttributeSearchQuery::new()
            .tags(vec![params.tag.clone()])
            .limit(limit);

        match self.misp.attributes().search(query).await {
            Ok(attrs) => {
                if attrs.is_empty() {
                    return Self::not_found_result(&format!(
                        "attributes with tag '{}'",
                        params.tag
                    ));
                }

                let mut text = format!(
                    "Found {} attribute(s) with tag '{}':\n",
                    attrs.len(),
                    params.tag
                );

                for attr in &attrs {
                    text.push_str(&format!(
                        "\n[{}] {}: {} (Event: {})",
                        attr.category, attr.attr_type, attr.value, attr.event_id
                    ));
                }

                Self::success_result(vec![rmcp::model::Content::text(text)])
            }
            Err(e) => {
                let err_msg = Self::format_error("Attributes", "searching by tag", &e);
                tracing::error!("{}", err_msg);
                Self::error_result(err_msg)
            }
        }
    }

    pub async fn get_recent_iocs(
        &self,
        params: GetRecentIocsParams,
    ) -> Result<CallToolResult, McpError> {
        let last = params.last.clone().unwrap_or_else(|| "7d".to_string());
        let limit = params.limit.unwrap_or(100);
        tracing::info!(last = %last, to_ids = ?params.to_ids, limit = %limit, "Getting recent IOCs");

        let mut query = AttributeSearchQuery::new().last(&last).limit(limit);

        if let Some(to_ids) = params.to_ids {
            query = query.to_ids(to_ids);
        }

        match self.misp.attributes().search(query).await {
            Ok(attrs) => {
                if attrs.is_empty() {
                    return Self::not_found_result(&format!("IOCs from the last {}", last));
                }

                let mut text = format!(
                    "Found {} IOC(s) from the last {}{}:\n",
                    attrs.len(),
                    last,
                    if params.to_ids.unwrap_or(false) {
                        " (to_ids=true)"
                    } else {
                        ""
                    }
                );

                let mut by_type: std::collections::HashMap<String, Vec<&misp_client::Attribute>> =
                    std::collections::HashMap::new();
                for attr in &attrs {
                    by_type
                        .entry(attr.attr_type.clone())
                        .or_default()
                        .push(attr);
                }

                for (attr_type, attrs) in by_type {
                    text.push_str(&format!("\n## {} ({}):", attr_type, attrs.len()));
                    for attr in attrs.iter().take(20) {
                        text.push_str(&format!("\n  - {}", attr.value));
                    }
                    if attrs.len() > 20 {
                        text.push_str(&format!("\n  ... and {} more", attrs.len() - 20));
                    }
                }

                Self::success_result(vec![rmcp::model::Content::text(text)])
            }
            Err(e) => {
                let err_msg = Self::format_error("Attributes", "getting recent IOCs", &e);
                tracing::error!("{}", err_msg);
                Self::error_result(err_msg)
            }
        }
    }

    pub async fn get_threat_actor_iocs(
        &self,
        params: GetThreatActorIocsParams,
    ) -> Result<CallToolResult, McpError> {
        let limit = params.limit.unwrap_or(100);
        tracing::info!(threat_actor = %params.threat_actor, limit = %limit, "Getting threat actor IOCs");

        let tag = format!("misp-galaxy:threat-actor=\"{}\"", params.threat_actor);
        let query = AttributeSearchQuery::new()
            .tags(vec![tag.clone()])
            .limit(limit);

        match self.misp.attributes().search(query).await {
            Ok(attrs) => {
                if attrs.is_empty() {
                    return Self::not_found_result(&format!(
                        "IOCs for threat actor '{}'",
                        params.threat_actor
                    ));
                }

                let mut text = format!(
                    "Found {} IOC(s) attributed to '{}':\n",
                    attrs.len(),
                    params.threat_actor
                );

                let mut by_type: std::collections::HashMap<String, Vec<&misp_client::Attribute>> =
                    std::collections::HashMap::new();
                for attr in &attrs {
                    by_type
                        .entry(attr.attr_type.clone())
                        .or_default()
                        .push(attr);
                }

                for (attr_type, attrs) in by_type {
                    text.push_str(&format!("\n## {} ({}):", attr_type, attrs.len()));
                    for attr in attrs.iter().take(10) {
                        text.push_str(&format!("\n  - {} (Event: {})", attr.value, attr.event_id));
                    }
                    if attrs.len() > 10 {
                        text.push_str(&format!("\n  ... and {} more", attrs.len() - 10));
                    }
                }

                Self::success_result(vec![rmcp::model::Content::text(text)])
            }
            Err(e) => {
                let err_msg = Self::format_error("Attributes", "getting threat actor IOCs", &e);
                tracing::error!("{}", err_msg);
                Self::error_result(err_msg)
            }
        }
    }

    pub async fn list_galaxies(
        &self,
        params: ListGalaxiesParams,
    ) -> Result<CallToolResult, McpError> {
        tracing::info!(galaxy_type = ?params.galaxy_type, "Listing MISP galaxies");

        match self.misp.galaxies().list().await {
            Ok(galaxies) => {
                let filtered: Vec<_> = if let Some(ref gtype) = params.galaxy_type {
                    galaxies
                        .iter()
                        .filter(|g| g.galaxy_type.contains(gtype))
                        .collect()
                } else {
                    galaxies.iter().collect()
                };

                if filtered.is_empty() {
                    return Self::not_found_result("galaxies");
                }

                let mut text = format!("Found {} galaxy(ies):\n", filtered.len());

                for galaxy in filtered {
                    text.push_str(&format!(
                        "\n- {} [{}]: {} clusters",
                        galaxy.name,
                        galaxy.galaxy_type,
                        galaxy.clusters.len()
                    ));
                    if let Some(desc) = &galaxy.description {
                        let short_desc = if desc.len() > 80 {
                            format!("{}...", &desc[..80])
                        } else {
                            desc.clone()
                        };
                        text.push_str(&format!("\n  {}", short_desc));
                    }
                }

                Self::success_result(vec![rmcp::model::Content::text(text)])
            }
            Err(e) => {
                let err_msg = Self::format_error("Galaxies", "listing galaxies", &e);
                tracing::error!("{}", err_msg);
                Self::error_result(err_msg)
            }
        }
    }
}

impl ToolModule for HuntingTools {}
