//! Named project registry loaded from `projects.toml`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::policy::{PathError, Policy};

/// A project and its named tasks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Project {
    /// Absolute project path.
    pub path: String,
    /// Optional description.
    #[serde(default)]
    pub description: Option<String>,
    /// Named shell tasks.
    #[serde(default)]
    pub tasks: HashMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
struct ProjectsFile {
    #[serde(default)]
    projects: HashMap<String, Project>,
}

/// Loaded project registry.
#[derive(Debug, Clone, Default)]
pub struct Projects {
    entries: HashMap<String, Project>,
}

impl Projects {
    /// Load a projects file. A missing file yields an empty registry.
    pub fn load(path: &Path, policy: &Policy) -> Result<Self, ProjectError> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default())
            }
            Err(source) => {
                return Err(ProjectError::Read {
                    path: path.display().to_string(),
                    source,
                })
            }
        };
        let file: ProjectsFile = toml::from_str(&text).map_err(|source| ProjectError::Parse {
            path: path.display().to_string(),
            source,
        })?;
        let mut entries = HashMap::new();
        for (name, mut project) in file.projects {
            let canonical = policy
                .read_path(&project.path, belay_proto::Scope::Read)
                .map_err(|error| ProjectError::Path {
                    name: name.clone(),
                    error,
                })?;
            project.path = canonical.display().to_string();
            entries.insert(name, project);
        }
        Ok(Self { entries })
    }

    /// List projects, sorted by name.
    pub fn list(&self) -> Vec<(String, Project)> {
        let mut projects: Vec<_> = self
            .entries
            .iter()
            .map(|(name, project)| (name.clone(), project.clone()))
            .collect();
        projects.sort_by(|a, b| a.0.cmp(&b.0));
        projects
    }

    /// Look up a project.
    pub fn get(&self, name: &str) -> Option<&Project> {
        self.entries.get(name)
    }

    /// Resolve a task command for a project.
    pub fn task(&self, name: &str, task: &str) -> Result<(PathBuf, String), ProjectError> {
        let project = self
            .entries
            .get(name)
            .ok_or_else(|| ProjectError::Unknown(name.to_owned()))?;
        let command = project
            .tasks
            .get(task)
            .ok_or_else(|| ProjectError::UnknownTask {
                project: name.to_owned(),
                task: task.to_owned(),
            })?;
        Ok((PathBuf::from(&project.path), command.clone()))
    }
}

/// Project errors.
#[derive(Debug, thiserror::Error)]
pub enum ProjectError {
    /// File read failed.
    #[error("cannot read projects {path}: {source}")]
    Read {
        /// Path.
        path: String,
        /// I/O.
        source: std::io::Error,
    },
    /// Parse failed.
    #[error("invalid projects {path}: {source}")]
    Parse {
        /// Path.
        path: String,
        /// TOML.
        source: toml::de::Error,
    },
    /// A project path failed policy.
    #[error("project {name}: {error}")]
    Path {
        /// Project name.
        name: String,
        /// Policy failure.
        error: PathError,
    },
    /// Unknown project.
    #[error("unknown project: {0}")]
    Unknown(String),
    /// Unknown task.
    #[error("unknown task {task} for project {project}")]
    UnknownTask {
        /// Project.
        project: String,
        /// Task.
        task: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{PathPolicy, PolicyConfig, PolicyDefaults};

    #[test]
    fn projects_are_jailed_to_allowed_roots() {
        let root = tempfile::tempdir().unwrap();
        let project_dir = root.path().join("app");
        std::fs::create_dir_all(&project_dir).unwrap();
        let policy = Policy::from_config(PolicyConfig {
            defaults: PolicyDefaults::default(),
            paths: PathPolicy {
                allowed_roots: vec![root.path().display().to_string()],
                deny: Vec::new(),
            },
            commands: Default::default(),
        })
        .unwrap();
        let file = root.path().join("projects.toml");
        std::fs::write(
            &file,
            format!(
                "[projects.app]\npath = \"{}\"\n[projects.app.tasks]\ntest = \"cargo test\"\n",
                project_dir.display()
            ),
        )
        .unwrap();
        let projects = Projects::load(&file, &policy).unwrap();
        let (path, command) = projects.task("app", "test").unwrap();
        assert_eq!(path, project_dir.canonicalize().unwrap());
        assert_eq!(command, "cargo test");
        assert!(projects.task("app", "missing").is_err());
    }
}
