export type ToolScope = 'read' | 'operate' | 'admin' | 'root';

export type ToolEntry = {
  name: string;
  scope: ToolScope;
  description: string;
  args: string;
  returns?: string;
};

export type ToolGroup = {
  id: string;
  title: string;
  blurb: string;
  tools: ToolEntry[];
};

export const toolGroups: ToolGroup[] = [
  {
    id: 'sessions',
    title: 'Sessions',
    blurb: 'Long-lived agents. Read by byte cursor, not by time window.',
    tools: [
      {
        name: 'session_list',
        scope: 'read',
        description: 'List every session with state, pid, idle time, and last activity.',
        args: '',
        returns: 'SessionListData',
      },
      {
        name: 'session_start',
        scope: 'operate',
        description: 'Start an agent definition from agents.d and return its session id.',
        args: 'agent_type: string, name?: string, cwd?: string, prompt?: string',
        returns: 'SessionInfo',
      },
      {
        name: 'session_adopt_tmux',
        scope: 'operate',
        description: 'Attach to an existing tmux target without restarting it.',
        args: 'target: string, name?: string',
        returns: 'SessionInfo',
      },
      {
        name: 'session_send',
        scope: 'operate',
        description: 'Send text, optionally followed by Enter.',
        args: 'id: string, text: string, enter = true',
      },
      {
        name: 'session_key',
        scope: 'operate',
        description: 'Send a named key: C-c, Escape, Enter, Tab, arrows, Backspace.',
        args: 'id: string, key: string',
      },
      {
        name: 'session_read',
        scope: 'read',
        description: 'Read output after a byte cursor. wait_ms long-polls for new bytes.',
        args: 'id: string, since_cursor?: number, wait_ms <= 25000, max_bytes: number, mode: text|raw|screen',
        returns: 'SessionReadResult',
      },
      {
        name: 'session_screen',
        scope: 'read',
        description: 'Capture the visible terminal screen.',
        args: 'id: string',
        returns: 'SessionScreenResult',
      },
      {
        name: 'session_wait',
        scope: 'read',
        description: 'Wait until idle, awaiting input, exited, or the screen matches a regex.',
        args: 'id: string, until: idle|awaiting_input|exit|regex, regex?: string, timeout_ms <= 25000',
        returns: 'SessionWaitResult',
      },
      {
        name: 'session_stop',
        scope: 'operate',
        description: 'Stop a session. Signals go to the PTY; tmux sessions are killed.',
        args: 'id: string, signal?: string',
      },
      {
        name: 'session_restart',
        scope: 'operate',
        description: 'Restart a managed session, keeping its id and output log.',
        args: 'id: string',
      },
    ],
  },
  {
    id: 'jobs',
    title: 'Jobs',
    blurb: 'Detached commands with files, cursors, timeouts, and recovery.',
    tools: [
      {
        name: 'job_start',
        scope: 'operate',
        description: 'Start a detached job under setsid and return immediately.',
        args: 'command: string, cwd?: string, timeout_s?: number, tier?: string',
        returns: 'JobInfo',
      },
      {
        name: 'job_status',
        scope: 'read',
        description: 'Point-in-time job state, pid, exit code, and timestamps.',
        args: 'id: string',
        returns: 'JobInfo',
      },
      {
        name: 'job_tail',
        scope: 'read',
        description: 'Read stdout and stderr from a cursor, with separate next cursors.',
        args: 'id: string, since?: number, max_bytes?: number',
        returns: 'JobTailResult',
      },
      {
        name: 'job_wait',
        scope: 'read',
        description: 'Wait for a job to leave queued/running, up to 25 seconds.',
        args: 'id: string, timeout_ms <= 25000',
        returns: 'JobWaitData',
      },
      {
        name: 'job_kill',
        scope: 'operate',
        description: 'Terminate the job process group, then force-kill after a grace period.',
        args: 'id: string',
      },
      {
        name: 'job_list',
        scope: 'read',
        description: 'List jobs, newest first.',
        args: '',
        returns: 'JobListData',
      },
    ],
  },
  {
    id: 'events',
    title: 'Events and watches',
    blurb: 'One journal for what happened while you were away.',
    tools: [
      {
        name: 'events_since',
        scope: 'read',
        description: 'Read the event journal after a sequence cursor.',
        args: 'cursor: number, kinds?: string[], limit <= 200',
        returns: 'EventsData',
      },
      {
        name: 'watch_create',
        scope: 'operate',
        description: 'Fire an event when a session output chunk matches a regex.',
        args: 'session_id: string, regex: string, once: boolean',
        returns: 'WatchInfo',
      },
      {
        name: 'watch_list',
        scope: 'read',
        description: 'List watches and their last fire time.',
        args: '',
        returns: 'WatchInfo[]',
      },
      {
        name: 'watch_delete',
        scope: 'operate',
        description: 'Delete a watch.',
        args: 'id: string',
      },
      {
        name: 'notify_test',
        scope: 'admin',
        description: 'Send a test message to configured ntfy/Telegram channels.',
        args: '',
      },
    ],
  },
  {
    id: 'projects',
    title: 'Projects',
    blurb: 'Named paths and tasks from projects.toml.',
    tools: [
      {
        name: 'project_list',
        scope: 'read',
        description: 'List projects and their task names.',
        args: '',
      },
      {
        name: 'project_info',
        scope: 'read',
        description: 'Show a project path, description, and tasks.',
        args: 'name: string',
      },
      {
        name: 'project_run',
        scope: 'operate',
        description: 'Run a named task as a detached job in the project directory.',
        args: 'name: string, task: string',
        returns: 'JobInfo',
      },
    ],
  },
  {
    id: 'files',
    title: 'Files',
    blurb: 'Jailed, canonicalized, atomic. No symlink or traversal escapes.',
    tools: [
      {
        name: 'fs_list',
        scope: 'read',
        description: 'List a directory inside allowed roots.',
        args: 'path: string',
      },
      {
        name: 'fs_read',
        scope: 'read',
        description: 'Read a file range; binary files are flagged.',
        args: 'path: string, offset?: number, limit?: number',
      },
      {
        name: 'fs_write',
        scope: 'admin',
        description: 'Write atomically inside allowed roots, optional Unix mode.',
        args: 'path: string, content: string, mode?: number',
      },
      {
        name: 'fs_search',
        scope: 'read',
        description: 'Regex search under a root, capped at 5,000 entries and 200 matches.',
        args: 'pattern: string, root?: string',
      },
      {
        name: 'fs_patch',
        scope: 'admin',
        description: 'Apply a unified diff to one file; every header must match that file.',
        args: 'path: string, unified_diff: string',
      },
    ],
  },
  {
    id: 'git',
    title: 'Git',
    blurb: 'Reads are cheap; writes need operate and a reviewed tree.',
    tools: [
      {
        name: 'git_status',
        scope: 'read',
        description: 'Porcelain status with branch information.',
        args: 'path: string',
      },
      {
        name: 'git_diff',
        scope: 'read',
        description: 'Diff working tree or staged changes.',
        args: 'path: string, staged?: boolean',
      },
      {
        name: 'git_log',
        scope: 'read',
        description: 'One-line log, newest first.',
        args: 'path: string, limit?: number',
      },
      {
        name: 'git_pull',
        scope: 'operate',
        description: 'Fast-forward only pull.',
        args: 'path: string',
      },
      {
        name: 'git_commit',
        scope: 'operate',
        description: 'Stage everything and commit with the given message.',
        args: 'path: string, message: string',
      },
      {
        name: 'git_push',
        scope: 'operate',
        description: 'Push the current branch.',
        args: 'path: string',
      },
    ],
  },
  {
    id: 'system',
    title: 'System',
    blurb: 'Host metrics, systemd, and read-only Docker inspection.',
    tools: [
      {
        name: 'host_status',
        scope: 'read',
        description: 'CPU count, load, memory, root disk, network counters, uptime.',
        args: '',
      },
      {
        name: 'service_status',
        scope: 'read',
        description: 'Active state, sub-state, main pid, exit status, unit-file state.',
        args: 'unit: string',
      },
      {
        name: 'service_logs',
        scope: 'read',
        description: 'Recent journal lines for a unit.',
        args: 'unit: string, lines?: number',
      },
      {
        name: 'service_restart',
        scope: 'operate',
        description: 'Restart a systemd unit.',
        args: 'unit: string',
      },
      {
        name: 'docker_ps',
        scope: 'read',
        description: 'Running containers.',
        args: '',
      },
      {
        name: 'docker_logs',
        scope: 'read',
        description: 'Container logs with a tail limit.',
        args: 'container: string, lines?: number',
      },
    ],
  },
  {
    id: 'root',
    title: 'Root and approvals',
    blurb: 'The model can request. Only the owner can approve.',
    tools: [
      {
        name: 'root_exec',
        scope: 'root',
        description: 'Create a pending approval bound to the exact command and cwd. Never executes.',
        args: 'command: string, cwd?: string, reason: string',
        returns: 'ApprovalInfo',
      },
      {
        name: 'approval_status',
        scope: 'read',
        description: 'Read approval state and expiry; expired pendings are marked.',
        args: 'id: string',
        returns: 'ApprovalInfo',
      },
      {
        name: 'root_run_approved',
        scope: 'root',
        description: 'Run an approved command once. Rechecks hash, expiry, tier, and policy.',
        args: 'id: string',
      },
    ],
  },
  {
    id: 'admin',
    title: 'Admin',
    blurb: 'Operational controls that cannot be undone from inside a prompt.',
    tools: [
      {
        name: 'lockdown',
        scope: 'admin',
        description: 'Enable lockdown; scopes above read are refused. Disable only with belayctl unlock.',
        args: 'enabled: boolean',
      },
      {
        name: 'audit_verify',
        scope: 'admin',
        description: 'Verify the append-only, hash-chained audit log.',
        args: '',
      },
    ],
  },
];
