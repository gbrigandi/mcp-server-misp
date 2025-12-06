pub mod enrichment;
pub mod hunting;

use rmcp::model::{CallToolResult, Content};
use rmcp::ErrorData as McpError;

pub trait ToolModule {
    fn format_error(component: &str, operation: &str, error: &dyn std::fmt::Display) -> String {
        format!("Error {} from MISP {}: {}", operation, component, error)
    }

    fn success_result(content: Vec<Content>) -> Result<CallToolResult, McpError> {
        Ok(CallToolResult::success(content))
    }

    fn error_result(message: String) -> Result<CallToolResult, McpError> {
        Ok(CallToolResult::error(vec![Content::text(message)]))
    }

    fn not_found_result(resource: &str) -> Result<CallToolResult, McpError> {
        let message = format!("No {} found matching the specified criteria.", resource);
        Ok(CallToolResult::success(vec![Content::text(message)]))
    }
}
