use crate::Tool;
use mrml_error::{Result, anyhow};
use mrml_runtime::{Command, Text};
use mrml_runtime::{Text as String, mrml_format as format};
use serde_json::json;

fn checkpoint_oid(output: &[u8]) -> Result<&str> {
    let line = core::str::from_utf8(output).map_err(|_| anyhow!("invalid checkpoint object ID"))?;
    let id = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line);
    if !matches!(id.len(), 40 | 64)
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || id.bytes().all(|b| b == b'0')
    {
        return Err(anyhow!("invalid checkpoint object ID"));
    }
    Ok(id)
}

fn verify_checkpoint_commit(root: &str, id: &str) -> Result<()> {
    let kind = Command::new("git")
        .args(["cat-file", "-t", id])
        .current_dir(root)
        .output()?;
    if !kind.status.success()
        || !(&kind.stdout[..] == b"commit\n" || &kind.stdout[..] == b"commit\r\n")
    {
        return Err(anyhow!(
            "checkpoint object is unavailable or is not a commit"
        ));
    }
    Ok(())
}

pub struct GitCheckpointTool;
impl Tool for GitCheckpointTool {
    fn name(&self) -> &'static str {
        "git_checkpoint"
    }

    fn description(&self) -> &'static str {
        "Create a temporary git checkpoint snapshot before making large code refactors."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "message": {
                    "type": "string",
                    "description": "Optional description for the checkpoint snapshot"
                }
            }
        })
    }

    async fn execute(&self, workspace_root: &str, args: serde_json::Value) -> Result<String> {
        let msg = args["message"].as_str().unwrap_or("gemma-vibe-checkpoint");

        let stash_output = Command::new("git")
            .args(["stash", "create", msg])
            .current_dir(workspace_root)
            .output()?;

        if !stash_output.status.success() {
            return Err(anyhow!("stash create failed"));
        }

        if stash_output.stdout.is_empty() {
            // No changes to stash, save HEAD hash
            let head_output = Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(workspace_root)
                .output()?;
            if !head_output.status.success() {
                return Err(anyhow!("checkpoint HEAD lookup failed"));
            }
            let head_hash = checkpoint_oid(&head_output.stdout)?;
            verify_checkpoint_commit(workspace_root, head_hash)?;
            Ok(format!("Checkpoint created at HEAD: {}", head_hash))
        } else {
            let commit_hash = checkpoint_oid(&stash_output.stdout)?;
            verify_checkpoint_commit(workspace_root, commit_hash)?;
            let store_output = Command::new("git")
                .args(["stash", "store", "-m", msg, commit_hash])
                .current_dir(workspace_root)
                .output()?;

            if store_output.status.success() {
                Ok(format!(
                    "Stored Git checkpoint [{}] ('{}').",
                    commit_hash, msg
                ))
            } else {
                Err(anyhow!("stash store failed"))
            }
        }
    }
}

pub struct GitRollbackTool;
impl Tool for GitRollbackTool {
    fn name(&self) -> &'static str {
        "git_rollback"
    }

    fn description(&self) -> &'static str {
        "Rollback uncommitted changes or revert workspace back to previous git state."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "checkpoint_id": {
                    "type": "string",
                    "description": "Optional specific commit hash or stash identifier to restore"
                }
            }
        })
    }

    async fn execute(&self, workspace_root: &str, args: serde_json::Value) -> Result<String> {
        if let Some(target) = args["checkpoint_id"].as_str() {
            let output = Command::new("git")
                .args(["checkout", target, "--", "."])
                .current_dir(workspace_root)
                .output()?;
            let stderr = Text::from_utf8_lossy(&output.stderr);
            if output.status.success() {
                Ok(format!(
                    "Successfully restored workspace to checkpoint '{}'.",
                    target
                ))
            } else {
                Err(anyhow!("Failed to rollback to {}: {}", target, stderr))
            }
        } else {
            // Revert all working tree modifications
            let output = Command::new("git")
                .args(["checkout", "--", "."])
                .current_dir(workspace_root)
                .output()?;
            if output.status.success() {
                Ok(
                    "Successfully discarded all uncommitted changes and restored working tree."
                        .into(),
                )
            } else {
                let stderr = Text::from_utf8_lossy(&output.stderr);
                Err(anyhow!("Failed to rollback changes: {}", stderr))
            }
        }
    }
}

pub struct GitDiffTool;
impl Tool for GitDiffTool {
    fn name(&self) -> &'static str {
        "git_diff"
    }

    fn description(&self) -> &'static str {
        "View uncommitted git modifications across workspace files."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {}
        })
    }

    async fn execute(&self, workspace_root: &str, _args: serde_json::Value) -> Result<String> {
        let output = Command::new("git")
            .args(["diff", "--stat"])
            .current_dir(workspace_root)
            .output()?;

        if !output.status.success() {
            return Err(anyhow!("git diff --stat failed"));
        }
        let stat = Text::from_utf8_lossy(&output.stdout);
        let detail_output = Command::new("git")
            .args(["diff"])
            .current_dir(workspace_root)
            .output()?;
        if !detail_output.status.success() {
            return Err(anyhow!("git diff failed"));
        }
        let detail = Text::from_utf8_lossy(&detail_output.stdout);

        if stat.trim().is_empty() && detail.trim().is_empty() {
            Ok("No uncommitted changes in working tree.".into())
        } else {
            Ok(format!(
                "--- GIT DIFF SUMMARY ---\n{}\n--- DETAILED DIFF ---\n{}",
                stat.trim(),
                detail.trim()
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_diff_refuses_to_report_clean_when_git_failed() {
        use mrml_runtime::{
            create_new_directory, join_path, process_id, remove_dir_all, temporary_directory,
            write_file,
        };

        let root = join_path(
            &temporary_directory(),
            &format!("mrml-host-diff-failure-{}", process_id()),
        );
        create_new_directory(&root).unwrap();
        write_file(&join_path(&root, ".git"), b"gitdir: absent\n").unwrap();

        let result = crate::block_on(GitDiffTool.execute(&root, json!({})));
        remove_dir_all(&root).unwrap();
        assert_eq!(format!("{}", result.unwrap_err()), "git diff --stat failed");
    }

    #[test]
    fn git_diff_runs_through_native_process_capture() {
        use mrml_runtime::{
            create_new_directory, join_path, process_id, remove_dir_all, temporary_directory,
            write_file,
        };

        let root = join_path(&temporary_directory(), &format!("mrml-host-diff-{}", process_id()));
        create_new_directory(&root).unwrap();
        let admin = join_path(&root, ".git");
        create_new_directory(&admin).unwrap();
        create_new_directory(&join_path(&admin, "objects")).unwrap();
        create_new_directory(&join_path(&admin, "refs")).unwrap();
        write_file(&join_path(&admin, "HEAD"), b"ref: refs/heads/main\n").unwrap();

        let output = crate::block_on(GitDiffTool.execute(&root, json!({})));
        remove_dir_all(&root).unwrap();
        assert_eq!(
            output.expect("git diff should run in the disposable repository"),
            "No uncommitted changes in working tree."
        );
    }
}
