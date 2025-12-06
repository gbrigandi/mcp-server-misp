use rmcp::{model::CallToolResult, ErrorData as McpError};
use std::sync::Arc;

use misp_client::MispClientFactory;

use super::ToolModule;

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct SearchIocParams {
    #[schemars(description = "The IOC value to search for (IP, domain, hash, URL, email, etc.)")]
    pub value: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct GetEventContextParams {
    #[schemars(description = "The event ID to retrieve full context for")]
    pub event_id: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct CheckWarninglistParams {
    #[schemars(
        description = "The value to check against warninglists (for false positive detection)"
    )]
    pub value: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct GetSightingsParams {
    #[schemars(description = "The IOC value to get sighting history for")]
    pub value: String,
}

#[derive(Clone)]
pub struct EnrichmentTools {
    misp: Arc<MispClientFactory>,
}

impl EnrichmentTools {
    pub fn new(misp: Arc<MispClientFactory>) -> Self {
        Self { misp }
    }

    pub async fn search_misp_ioc(
        &self,
        params: SearchIocParams,
    ) -> Result<CallToolResult, McpError> {
        tracing::info!(value = %params.value, "Searching MISP for IOC");

        match self.misp.attributes().search_by_value(&params.value).await {
            Ok(attrs) => {
                if attrs.is_empty() {
                    return Self::not_found_result(&format!("IOC '{}'", params.value));
                }

                let mut results = Vec::new();
                results.push(rmcp::model::Content::text(format!(
                    "Found {} attribute(s) matching '{}'\n",
                    attrs.len(),
                    params.value
                )));

                for attr in &attrs {
                    let mut text = format!(
                        "---\nEvent ID: {}\nType: {}\nCategory: {}\nValue: {}\nTo IDS: {}",
                        attr.event_id, attr.attr_type, attr.category, attr.value, attr.to_ids
                    );

                    if let Some(comment) = &attr.comment {
                        if !comment.is_empty() {
                            text.push_str(&format!("\nComment: {}", comment));
                        }
                    }

                    if !attr.tags.is_empty() {
                        let tag_names: Vec<&str> =
                            attr.tags.iter().map(|t| t.name.as_str()).collect();
                        text.push_str(&format!("\nTags: {}", tag_names.join(", ")));
                    }

                    results.push(rmcp::model::Content::text(text));
                }

                Self::success_result(results)
            }
            Err(e) => {
                let err_msg = Self::format_error("Attributes", "searching IOC", &e);
                tracing::error!("{}", err_msg);
                Self::error_result(err_msg)
            }
        }
    }

    pub async fn get_event_context(
        &self,
        params: GetEventContextParams,
    ) -> Result<CallToolResult, McpError> {
        tracing::info!(event_id = %params.event_id, "Fetching MISP event context");

        match self.misp.events().get(&params.event_id).await {
            Ok(event) => {
                let mut text = format!(
                    "Event: {}\nUUID: {}\nInfo: {}\nThreat Level: {:?}\nAnalysis: {:?}\nPublished: {}",
                    event.id, event.uuid, event.info, event.threat_level_id, event.analysis, event.published
                );

                if let Some(date) = event.date {
                    text.push_str(&format!("\nDate: {}", date));
                }

                if let Some(org) = &event.orgc {
                    text.push_str(&format!("\nCreator Org: {}", org.name));
                }

                if !event.tags.is_empty() {
                    let tag_names: Vec<&str> = event.tags.iter().map(|t| t.name.as_str()).collect();
                    text.push_str(&format!("\nTags: {}", tag_names.join(", ")));
                }

                text.push_str(&format!("\nAttributes: {}", event.attributes.len()));
                text.push_str(&format!("\nObjects: {}", event.objects.len()));

                if !event.galaxies.is_empty() {
                    text.push_str("\n\nGalaxies:");
                    for galaxy in &event.galaxies {
                        text.push_str(&format!("\n  - {} ({})", galaxy.name, galaxy.galaxy_type));
                        for cluster in &galaxy.clusters {
                            text.push_str(&format!("\n    * {}", cluster.value));
                            if let Some(desc) = &cluster.description {
                                let short_desc = if desc.len() > 100 {
                                    format!("{}...", &desc[..100])
                                } else {
                                    desc.clone()
                                };
                                text.push_str(&format!(": {}", short_desc));
                            }
                        }
                    }
                }

                if !event.attributes.is_empty() {
                    text.push_str("\n\nKey Attributes (first 10):");
                    for attr in event.attributes.iter().take(10) {
                        text.push_str(&format!(
                            "\n  - [{}] {}: {}",
                            attr.category, attr.attr_type, attr.value
                        ));
                    }
                    if event.attributes.len() > 10 {
                        text.push_str(&format!("\n  ... and {} more", event.attributes.len() - 10));
                    }
                }

                Self::success_result(vec![rmcp::model::Content::text(text)])
            }
            Err(e) => {
                let err_msg = Self::format_error("Events", "fetching event context", &e);
                tracing::error!("{}", err_msg);
                Self::error_result(err_msg)
            }
        }
    }

    pub async fn check_warninglist(
        &self,
        params: CheckWarninglistParams,
    ) -> Result<CallToolResult, McpError> {
        tracing::info!(value = %params.value, "Checking MISP warninglists");

        match self.misp.warninglists().check_value(&params.value).await {
            Ok(result) => {
                if !result.matched {
                    return Self::success_result(vec![rmcp::model::Content::text(format!(
                        "'{}' is NOT on any warninglist - proceed with investigation",
                        params.value
                    ))]);
                }

                let mut text = format!(
                    "'{}' found on {} warninglist(s):\n",
                    params.value,
                    result.warninglists.len()
                );

                for wl in &result.warninglists {
                    text.push_str(&format!("\n  - {} (ID: {})", wl.name, wl.id));
                    if let Some(matched_entry) = &wl.matched {
                        text.push_str(&format!(" - matched: {}", matched_entry));
                    }
                }

                text.push_str("\n\nWARNING: IOC is on warninglist(s) - possible false positive!");

                Self::success_result(vec![rmcp::model::Content::text(text)])
            }
            Err(e) => {
                let err_msg = Self::format_error("Warninglists", "checking value", &e);
                tracing::error!("{}", err_msg);
                Self::error_result(err_msg)
            }
        }
    }

    pub async fn get_sightings(
        &self,
        params: GetSightingsParams,
    ) -> Result<CallToolResult, McpError> {
        tracing::info!(value = %params.value, "Getting MISP sighting history");

        match self.misp.sightings().count_for_value(&params.value).await {
            Ok(count) => {
                let text = format!(
                    "Sighting history for '{}':\n\nTotal sightings: {}\nPositive: {}\nNegative: {}\nExpiration: {}",
                    params.value, count.total, count.positive, count.negative, count.expiration
                );

                Self::success_result(vec![rmcp::model::Content::text(text)])
            }
            Err(e) => {
                let err_msg = Self::format_error("Sightings", "counting sightings", &e);
                tracing::error!("{}", err_msg);
                Self::error_result(err_msg)
            }
        }
    }
}

impl ToolModule for EnrichmentTools {}
