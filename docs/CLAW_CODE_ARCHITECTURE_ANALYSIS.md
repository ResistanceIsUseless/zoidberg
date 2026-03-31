# Claw-Code Architecture Analysis

Exhaustive analysis of [instructkr/claw-code](https://github.com/instructkr/claw-code) — a Python clean-room rewrite of Claude Code's agent harness architecture. Extracted 2026-03-31.

---

## 1. Overall Architecture

### What It Is
Claw-code is a structural mirror of Claude Code's TypeScript agent harness, ported to Python. It captures the *shape* of the original system — file-for-file mappings, subsystem decomposition, command/tool inventories, and runtime lifecycle — rather than being a fully functional reimplementation. The value is in what the structure reveals about Claude Code's architecture.

### Major Components (Dependency Flow)

```
main.py (CLI entrypoint)
  ├── runtime.py          PortRuntime + RuntimeSession (the agent runtime core)
  │     ├── query_engine.py   QueryEnginePort (turn submission, streaming, budget, compaction)
  │     │     ├── transcript.py    TranscriptStore (message replay / compaction)
  │     │     ├── session_store.py StoredSession (JSON persistence)
  │     │     └── port_manifest.py PortManifest (workspace introspection)
  │     ├── commands.py       PORTED_COMMANDS + CommandExecution
  │     ├── tools.py          PORTED_TOOLS + ToolExecution + permission filtering
  │     ├── execution_registry.py  ExecutionRegistry (unified dispatch)
  │     ├── context.py        PortContext (workspace awareness)
  │     ├── setup.py          WorkspaceSetup + SetupReport (bootstrap)
  │     ├── system_init.py    build_system_init_message()
  │     ├── history.py        HistoryLog (session audit trail)
  │     └── permissions.py    ToolPermissionContext (deny lists)
  ├── tool_pool.py        ToolPool assembly
  ├── command_graph.py    CommandGraph segmentation
  ├── bootstrap_graph.py  BootstrapGraph (7-stage startup)
  ├── remote_runtime.py   RuntimeModeReport (remote/ssh/teleport)
  ├── direct_modes.py     DirectModeReport (direct-connect/deep-link)
  ├── deferred_init.py    DeferredInitResult (trust-gated lazy init)
  ├── prefetch.py         PrefetchResult (MDM/keychain/project scan)
  ├── cost_tracker.py     CostTracker
  ├── costHook.py         apply_cost_hook()
  └── parity_audit.py     ParityAuditResult (TS-to-Python coverage)
```

### Subsystem Packages (29 Placeholder Packages)
Every subdirectory under `src/` corresponds 1:1 to a directory in the original Claude Code TypeScript source. Each contains an identical `__init__.py` template that loads metadata from `reference_data/subsystems/{name}.json`. This reveals the full decomposition of Claude Code:

| Package | TS Module Count | Key Sample Files |
|---------|----------------|------------------|
| `utils` | 564 | CircularBuffer, Shell, ShellCommand, agentContext, agentId |
| `components` | 389 | App.tsx, AgentProgressLine, CoordinatorAgentStatus |
| `services` | 130 | analytics/, api/claude.ts, api/client.ts, SessionMemory, MagicDocs |
| `hooks` | 104 | toolPermission/PermissionContext, handlers/{coordinator,interactive,swarmWorker}Handler |
| `bridge` | 31 | bridgeApi, bridgeMessaging, remoteBridgeCore, replBridge, WebSocket |
| `skills` | 20 | bundled/{batch,loop,remember,verify,scheduleRemoteAgents}, loadSkillsDir |
| `memdir` | 8 | findRelevantMemories, memoryScan, memoryAge, teamMemPaths |
| `entrypoints` | 8 | cli.tsx, init.ts, mcp.ts, sdk/coreSchemas |
| `state` | 6 | AppState, AppStateStore, store, selectors, teammateViewHelpers |
| `buddy` | 6 | CompanionSprite, companion, prompt, sprites |
| `remote` | 4 | RemoteSessionManager, SessionsWebSocket, remotePermissionBridge |
| `server` | 3 | createDirectConnectSession, directConnectManager |
| `plugins` | 2 | builtinPlugins, bundled/index |
| `coordinator` | 1 | coordinatorMode.ts |

### Zoidberg Relevance
The architecture reveals Claude Code is a **layered runtime** with clear separation: bootstrap -> setup -> routing -> tool/command dispatch -> turn loop -> persistence. For a Go agent, this layering is directly portable as distinct Go packages/interfaces. The coordinator/bridge/remote subsystems confirm Claude Code has first-class support for multi-agent coordination and remote execution — exactly what Zoidberg needs.

---

## 2. Session / Runtime Management

### RuntimeSession (`runtime.py:25-86`)

The central state container for a single agent session. All fields are set at bootstrap time:

```python
@dataclass
class RuntimeSession:
    prompt: str                              # The initial user prompt
    context: PortContext                      # Workspace awareness (file counts, paths)
    setup: WorkspaceSetup                    # Python/platform info
    setup_report: SetupReport                # Full bootstrap report
    system_init_message: str                 # The system prompt built from init
    history: HistoryLog                      # Ordered event audit trail
    routed_matches: list[RoutedMatch]        # Which commands/tools matched the prompt
    turn_result: TurnResult                  # The result of the first turn
    command_execution_messages: tuple[str, ...]
    tool_execution_messages: tuple[str, ...]
    stream_events: tuple[dict[str, object], ...]
    persisted_session_path: str              # JSON file on disk
```

Key insight: The session is a **snapshot** of the entire runtime state — context, routing decisions, execution results, streaming events, and persistence path — all in one object. This is the "session envelope" pattern.

### PortRuntime (`runtime.py:89-192`)

The runtime itself is stateless — it's a collection of methods that orchestrate session creation and turn execution. It never holds mutable state; state lives in `QueryEnginePort` and `RuntimeSession`.

```python
class PortRuntime:
    def route_prompt(prompt, limit) -> list[RoutedMatch]
    def bootstrap_session(prompt, limit) -> RuntimeSession
    def run_turn_loop(prompt, limit, max_turns, structured_output) -> list[TurnResult]
```

### Session Store (`session_store.py`)

Sessions are persisted as JSON files in `.port_sessions/{session_id}.json`:

```python
@dataclass(frozen=True)
class StoredSession:
    session_id: str
    messages: tuple[str, ...]
    input_tokens: int
    output_tokens: int
```

Restoring: `QueryEnginePort.from_saved_session(session_id)` reconstructs the engine with the stored message history and usage counters.

### Zoidberg Relevance
The stateless-runtime + session-snapshot pattern is ideal for Go. `PortRuntime` becomes a set of pure functions; `RuntimeSession` becomes a protobuf or struct. Session persistence is trivially JSON (or SQLite). The `from_saved_session` constructor pattern maps to a Go `func LoadSession(id string) (*Session, error)`.

---

## 3. Turn Loop / Execution Model

### `run_turn_loop()` (`runtime.py:154-167`)

The most architecturally significant function in the entire codebase:

```python
def run_turn_loop(self, prompt, limit=5, max_turns=3, structured_output=False) -> list[TurnResult]:
    engine = QueryEnginePort.from_workspace()
    engine.config = QueryEngineConfig(max_turns=max_turns, structured_output=structured_output)
    matches = self.route_prompt(prompt, limit=limit)
    command_names = tuple(match.name for match in matches if match.kind == 'command')
    tool_names = tuple(match.name for match in matches if match.kind == 'tool')
    results: list[TurnResult] = []
    for turn in range(max_turns):
        turn_prompt = prompt if turn == 0 else f'{prompt} [turn {turn + 1}]'
        result = engine.submit_message(turn_prompt, command_names, tool_names, ())
        results.append(result)
        if result.stop_reason != 'completed':
            break
    return results
```

**Key patterns:**
1. **Route first, then loop** — Prompt routing happens ONCE before the loop. Matched commands/tools are fixed for the session.
2. **Turn numbering** — After turn 1, the prompt gets `[turn N+1]` appended. This is how the agent tracks multi-turn context.
3. **Stop reasons** — The loop exits on any non-`completed` stop reason (budget exhaustion, max turns, etc.)
4. **Accumulated state** — The `engine` instance accumulates `mutable_messages`, `total_usage`, and `permission_denials` across turns.

### submit_message() (`query_engine.py:61-104`)

The core of each turn:

```python
def submit_message(self, prompt, matched_commands, matched_tools, denied_tools) -> TurnResult:
    # 1. Check max_turns limit
    if len(self.mutable_messages) >= self.config.max_turns:
        return TurnResult(..., stop_reason='max_turns_reached')

    # 2. Format output (plain text or structured JSON)
    output = self._format_output(summary_lines)

    # 3. Project token usage and check budget
    projected_usage = self.total_usage.add_turn(prompt, output)
    stop_reason = 'completed'
    if projected_usage.input_tokens + projected_usage.output_tokens > self.config.max_budget_tokens:
        stop_reason = 'max_budget_reached'

    # 4. Append to message history
    self.mutable_messages.append(prompt)
    self.transcript_store.append(prompt)

    # 5. Track permission denials
    self.permission_denials.extend(denied_tools)

    # 6. Update usage
    self.total_usage = projected_usage

    # 7. Compact if needed
    self.compact_messages_if_needed()

    return TurnResult(...)
```

### TurnResult (`query_engine.py:25-32`)

```python
@dataclass(frozen=True)
class TurnResult:
    prompt: str
    output: str
    matched_commands: tuple[str, ...]
    matched_tools: tuple[str, ...]
    permission_denials: tuple[PermissionDenial, ...]
    usage: UsageSummary
    stop_reason: str   # 'completed' | 'max_turns_reached' | 'max_budget_reached'
```

### QueryEngineConfig (`query_engine.py:16-21`)

```python
@dataclass(frozen=True)
class QueryEngineConfig:
    max_turns: int = 8
    max_budget_tokens: int = 2000
    compact_after_turns: int = 12
    structured_output: bool = False
    structured_retry_limit: int = 2
```

### Zoidberg Relevance
The turn loop is the heart of the agent. For Go:
- `TurnResult` is a natural struct with `StopReason` as an enum.
- The loop-with-budget-check pattern is critical for cost control.
- `compact_after_turns` reveals Claude Code uses **context window compaction** — when the message history gets too long, it truncates to the last N messages. In Go, this becomes a sliding window on `[]Message`.
- The structured output retry pattern (`structured_retry_limit: 2`) shows Claude Code retries JSON formatting failures — defensive robustness.

---

## 4. Tool System

### Tool Registration (`tools.py`)

Tools are loaded from a static JSON snapshot (`reference_data/tools_snapshot.json`) at import time:

```python
PORTED_TOOLS = load_tool_snapshot()  # tuple[PortingModule, ...], loaded once, cached via @lru_cache
```

Each tool is a `PortingModule(name, responsibility, source_hint, status)`.

The snapshot contains **184 entries** across **43 tool groups**. Key tool groups from the original Claude Code:

| Tool Group | Purpose |
|-----------|---------|
| `AgentTool` | Sub-agent spawning (forkSubagent, runAgent, resumeAgent, built-in agents) |
| `BashTool` | Shell execution |
| `FileEditTool` | File editing |
| `FileReadTool` | File reading |
| `FileWriteTool` | File writing |
| `GlobTool` | File pattern matching |
| `GrepTool` | Content search |
| `MCPTool` | MCP protocol integration |
| `TaskCreateTool` / `TaskGetTool` / `TaskListTool` / `TaskOutputTool` / `TaskStopTool` / `TaskUpdateTool` | Sub-task management (parallel execution) |
| `TeamCreateTool` / `TeamDeleteTool` | Team/swarm management |
| `WebFetchTool` / `WebSearchTool` | Web access |
| `SkillTool` | Skill loading |
| `LSPTool` | Language server protocol |
| `SendMessageTool` | Inter-agent messaging |
| `SleepTool` | Delay/wait |
| `RemoteTriggerTool` | Remote execution triggering |
| `ScheduleCronTool` | Scheduled execution |
| `EnterPlanModeTool` / `ExitPlanModeTool` | Plan mode toggling |
| `EnterWorktreeTool` / `ExitWorktreeTool` | Git worktree isolation |
| `TodoWriteTool` | Task tracking |
| `REPLTool` | Interactive REPL |
| `NotebookEditTool` | Jupyter notebook editing |

### Tool Filtering

```python
def get_tools(simple_mode=False, include_mcp=True, permission_context=None):
    tools = list(PORTED_TOOLS)
    if simple_mode:
        tools = [t for t in tools if t.name in {'BashTool', 'FileReadTool', 'FileEditTool'}]
    if not include_mcp:
        tools = [t for t in tools if 'mcp' not in t.name.lower()]
    return filter_tools_by_permission_context(tuple(tools), permission_context)
```

`simple_mode` reduces the tool set to just 3 core tools. This reveals Claude Code has a minimal-tool mode for constrained/faster execution.

### ToolPool (`tool_pool.py`)

```python
@dataclass(frozen=True)
class ToolPool:
    tools: tuple[PortingModule, ...]
    simple_mode: bool
    include_mcp: bool
```

The ToolPool is the assembled, filtered set of tools available for a session. It's constructed via `assemble_tool_pool(simple_mode, include_mcp, permission_context)`.

### Tool Execution (`tools.py:81-86`)

Currently a stub that returns a description of what *would* happen:

```python
def execute_tool(name, payload='') -> ToolExecution:
    module = get_tool(name)
    if module is None:
        return ToolExecution(name=name, ..., handled=False, message=f'Unknown mirrored tool: {name}')
    action = f"Mirrored tool '{module.name}' from {module.source_hint} would handle payload {payload!r}."
    return ToolExecution(..., handled=True, message=action)
```

### Zoidberg Relevance
The **AgentTool** group is the most important for Zoidberg. It reveals Claude Code's sub-agent system has:
- `forkSubagent.ts` — forking a sub-agent (likely with its own context/tools)
- `runAgent.ts` — executing an agent
- `resumeAgent.ts` — resuming a paused agent
- `agentMemory.ts` / `agentMemorySnapshot.ts` — agent-scoped memory
- Built-in agents: `exploreAgent`, `planAgent`, `generalPurposeAgent`, `verificationAgent`, `claudeCodeGuideAgent`
- `agentColorManager.ts` — visual differentiation of concurrent agents

The **Task*** tools reveal a full task lifecycle: create -> get -> list -> update -> output -> stop. This is a parallel execution framework where tasks can be spawned, monitored, and collected.

The `simple_mode` pattern should exist in Zoidberg as a way to constrain sub-agents to minimal toolsets for faster/cheaper execution.

---

## 5. Command System

### Commands vs Tools

Commands (`commands.py`) and tools (`tools.py`) are structurally identical — both are `PortingModule` instances loaded from JSON snapshots. The distinction is semantic:

- **Tools** = things the agent can invoke programmatically during execution (BashTool, FileReadTool, etc.)
- **Commands** = user-facing slash commands / modes (review, plan, compact, etc.)

There are **207 command entries** across **101 command groups**. Key commands:

| Command | Purpose |
|---------|---------|
| `agents` | Manage sub-agents |
| `branch` | Git branch operations |
| `bridge` | Bridge/remote connections |
| `compact` | Context compaction |
| `config` | Configuration management |
| `cost` | Cost tracking |
| `doctor` | Diagnostics |
| `hooks` | Hook management |
| `init` | Project initialization |
| `login/logout` | Authentication |
| `mcp` | MCP management |
| `memory` | Memory management |
| `model` | Model selection |
| `permissions` | Permission management |
| `plan` | Plan mode |
| `plugin` | Plugin management |
| `resume` | Resume sessions |
| `review` | Code review |
| `session` | Session management |
| `skills` | Skill management |
| `tasks` | Task management |
| `teleport` | Teleport between environments |
| `vim` | Vim mode |
| `voice` | Voice input |

### CommandGraph (`command_graph.py`)

Commands are segmented into three categories:

```python
@dataclass(frozen=True)
class CommandGraph:
    builtins: tuple[PortingModule, ...]      # Core built-in commands
    plugin_like: tuple[PortingModule, ...]   # Commands from plugins
    skill_like: tuple[PortingModule, ...]    # Commands from skills
```

### ExecutionRegistry (`execution_registry.py`)

The unified dispatch layer that wraps both commands and tools:

```python
@dataclass(frozen=True)
class ExecutionRegistry:
    commands: tuple[MirroredCommand, ...]
    tools: tuple[MirroredTool, ...]

    def command(self, name) -> MirroredCommand | None  # lookup by name
    def tool(self, name) -> MirroredTool | None        # lookup by name
```

Each `MirroredCommand` and `MirroredTool` has an `execute()` method that delegates to the underlying `execute_command()` / `execute_tool()` functions.

### Zoidberg Relevance
The command/tool distinction should be preserved in Zoidberg. Commands are user-facing interactions (slash commands in the CLI); tools are agent-invocable capabilities. The `ExecutionRegistry` pattern — a single registry with `command(name)` and `tool(name)` lookups — is clean and should map directly to a Go interface.

The `CommandGraph` segmentation (builtins vs plugin-like vs skill-like) reveals a plugin architecture where commands can come from three sources. In Zoidberg, this maps to: built-in commands, loaded plugins, and loaded skills.

---

## 6. Prompt Routing

### `route_prompt()` (`runtime.py:90-107`)

The routing algorithm determines which commands and tools are relevant to a user's prompt:

```python
def route_prompt(self, prompt, limit=5) -> list[RoutedMatch]:
    # 1. Tokenize the prompt
    tokens = {token.lower() for token in prompt.replace('/', ' ').replace('-', ' ').split() if token}

    # 2. Score each command and tool against the tokens
    by_kind = {
        'command': self._collect_matches(tokens, PORTED_COMMANDS, 'command'),
        'tool': self._collect_matches(tokens, PORTED_TOOLS, 'tool'),
    }

    # 3. Take the top match from each kind first (ensures diversity)
    selected = []
    for kind in ('command', 'tool'):
        if by_kind[kind]:
            selected.append(by_kind[kind].pop(0))

    # 4. Fill remaining slots from leftovers, sorted by score descending
    leftovers = sorted(
        [match for matches in by_kind.values() for match in matches],
        key=lambda item: (-item.score, item.kind, item.name),
    )
    selected.extend(leftovers[:max(0, limit - len(selected))])
    return selected[:limit]
```

### Token Scoring (`runtime.py:186-192`)

```python
@staticmethod
def _score(tokens, module) -> int:
    haystacks = [module.name.lower(), module.source_hint.lower(), module.responsibility.lower()]
    score = 0
    for token in tokens:
        if any(token in haystack for haystack in haystacks):
            score += 1
    return score
```

Simple substring matching: for each prompt token, check if it appears in the module's name, source hint, or responsibility. Score = number of matching tokens.

### RoutedMatch (`runtime.py:17-21`)

```python
@dataclass(frozen=True)
class RoutedMatch:
    kind: str          # 'command' or 'tool'
    name: str          # e.g. 'MCPTool' or 'review'
    source_hint: str   # e.g. 'tools/MCPTool/MCPTool.tsx'
    score: int         # token match count
```

### Diversity Guarantee
The routing always tries to include at least one command AND one tool in the results (if matches exist), preventing the top-N from being all commands or all tools.

### Zoidberg Relevance
The routing system is rudimentary (substring matching), but the **pattern** is valuable: tokenize prompt -> score against registries -> ensure diversity across categories -> limit results. In Zoidberg, this would be replaced with embedding-based similarity or a more sophisticated scoring function, but the diversity guarantee pattern is worth keeping.

---

## 7. Cost Tracking

### CostTracker (`cost_tracker.py`)

```python
@dataclass
class CostTracker:
    total_units: int = 0
    events: list[str] = field(default_factory=list)

    def record(self, label: str, units: int) -> None:
        self.total_units += units
        self.events.append(f'{label}:{units}')
```

### Cost Hook (`costHook.py`)

```python
def apply_cost_hook(tracker: CostTracker, label: str, units: int) -> CostTracker:
    tracker.record(label, units)
    return tracker
```

### UsageSummary (`models.py:29-37`)

Token-level tracking:

```python
@dataclass(frozen=True)
class UsageSummary:
    input_tokens: int = 0
    output_tokens: int = 0

    def add_turn(self, prompt: str, output: str) -> 'UsageSummary':
        return UsageSummary(
            input_tokens=self.input_tokens + len(prompt.split()),
            output_tokens=self.output_tokens + len(output.split()),
        )
```

Token estimation is word-count based (placeholder for real tokenization).

### Budget Enforcement (`query_engine.py:88-90`)

```python
if projected_usage.input_tokens + projected_usage.output_tokens > self.config.max_budget_tokens:
    stop_reason = 'max_budget_reached'
```

### Zoidberg Relevance
Two-tier cost tracking: `CostTracker` for generic unit-based tracking with event log, and `UsageSummary` for token-level tracking. The hook pattern (`apply_cost_hook`) allows injecting cost recording at any point in the pipeline. In Go, this becomes middleware/interceptor pattern. The budget check in `submit_message` is the enforcement point — it doesn't abort, it sets a stop reason, allowing the turn to complete but preventing further turns.

---

## 8. Permission Model

### ToolPermissionContext (`permissions.py`)

```python
@dataclass(frozen=True)
class ToolPermissionContext:
    deny_names: frozenset[str] = field(default_factory=frozenset)  # Exact name blocks
    deny_prefixes: tuple[str, ...] = ()                            # Prefix blocks

    @classmethod
    def from_iterables(cls, deny_names, deny_prefixes):
        return cls(
            deny_names=frozenset(name.lower() for name in (deny_names or [])),
            deny_prefixes=tuple(prefix.lower() for prefix in (deny_prefixes or [])),
        )

    def blocks(self, tool_name: str) -> bool:
        lowered = tool_name.lower()
        return lowered in self.deny_names or any(lowered.startswith(prefix) for prefix in self.deny_prefixes)
```

### Permission Filtering (tools.py:56-59)

```python
def filter_tools_by_permission_context(tools, permission_context):
    if permission_context is None:
        return tools
    return tuple(module for module in tools if not permission_context.blocks(module.name))
```

### Permission Denial Inference (`runtime.py:169-174`)

```python
def _infer_permission_denials(self, matches):
    denials = []
    for match in matches:
        if match.kind == 'tool' and 'bash' in match.name.lower():
            denials.append(PermissionDenial(
                tool_name=match.name,
                reason='destructive shell execution remains gated in the Python port'
            ))
    return denials
```

### From the TS Archive — Hooks System

The `hooks` subsystem reference data reveals a sophisticated permission handling system:
- `hooks/toolPermission/PermissionContext.ts` — The real permission context
- `hooks/toolPermission/handlers/coordinatorHandler.ts` — Permission handling for coordinator mode
- `hooks/toolPermission/handlers/interactiveHandler.ts` — Permission handling for interactive mode (user approval)
- `hooks/toolPermission/handlers/swarmWorkerHandler.ts` — Permission handling for swarm workers
- `hooks/toolPermission/permissionLogging.ts` — Permission audit logging

### CLI Integration

```bash
python3 -m src.main tools --deny-tool BashTool --deny-prefix mcp
```

### Zoidberg Relevance
The permission model has two layers: **static deny lists** (configured at startup) and **dynamic inference** (evaluated at routing time). The TS archive reveals three permission handlers — coordinator, interactive, and swarm worker — which suggests different permission profiles for different execution contexts. In Zoidberg:
- Sub-agents spawned for exploration might have restricted permissions (no writes)
- Coordinator agents might have elevated permissions
- User-facing agents require interactive approval for destructive operations
- Each should be a different `PermissionContext` implementation

---

## 9. Streaming / Event Model

### `stream_submit_message()` (`query_engine.py:106-127`)

A generator-based streaming protocol:

```python
def stream_submit_message(self, prompt, matched_commands, matched_tools, denied_tools):
    yield {'type': 'message_start', 'session_id': self.session_id, 'prompt': prompt}

    if matched_commands:
        yield {'type': 'command_match', 'commands': matched_commands}

    if matched_tools:
        yield {'type': 'tool_match', 'tools': matched_tools}

    if denied_tools:
        yield {'type': 'permission_denial', 'denials': [d.tool_name for d in denied_tools]}

    result = self.submit_message(prompt, matched_commands, matched_tools, denied_tools)

    yield {'type': 'message_delta', 'text': result.output}

    yield {
        'type': 'message_stop',
        'usage': {'input_tokens': result.usage.input_tokens, 'output_tokens': result.usage.output_tokens},
        'stop_reason': result.stop_reason,
        'transcript_size': len(self.transcript_store.entries),
    }
```

### Event Types

| Event Type | When | Payload |
|-----------|------|---------|
| `message_start` | Beginning of turn | session_id, prompt |
| `command_match` | After routing | matched command names |
| `tool_match` | After routing | matched tool names |
| `permission_denial` | After permission check | denied tool names |
| `message_delta` | During response generation | text content |
| `message_stop` | End of turn | usage stats, stop_reason, transcript_size |

### Zoidberg Relevance
This is the Anthropic streaming API event model mirrored for the agent harness. The event types map directly to what a Go agent needs:
- `message_start` = begin streaming to UI
- `command_match` / `tool_match` = show the user what the agent is considering
- `permission_denial` = prompt for approval
- `message_delta` = incremental output
- `message_stop` = final stats

In Go, this maps to a `chan Event` or Server-Sent Events. The `RuntimeSession.stream_events` field stores these as a tuple for replay.

---

## 10. Multi-Turn Conversation Management

### Message History

`QueryEnginePort.mutable_messages: list[str]` — mutable list of all prompts submitted in a session.

### Context Window Compaction (`query_engine.py:129-132`)

```python
def compact_messages_if_needed(self) -> None:
    if len(self.mutable_messages) > self.config.compact_after_turns:
        self.mutable_messages[:] = self.mutable_messages[-self.config.compact_after_turns:]
    self.transcript_store.compact(self.config.compact_after_turns)
```

When the message count exceeds `compact_after_turns` (default: 12), the history is truncated to only the most recent N messages. This is applied **after every turn** via `submit_message()`.

### TranscriptStore (`transcript.py`)

A parallel message store with flush semantics:

```python
@dataclass
class TranscriptStore:
    entries: list[str] = field(default_factory=list)
    flushed: bool = False

    def append(entry): ...     # Add message, mark as not flushed
    def compact(keep_last): ... # Truncate to last N entries
    def replay() -> tuple: ...  # Return all entries
    def flush(): ...            # Mark as flushed (for persistence)
```

### Session Persistence Flow

```
QueryEnginePort.persist_session()
  -> flush_transcript()  (marks transcript as flushed)
  -> save_session(StoredSession)  (writes JSON to .port_sessions/)
```

### Zoidberg Relevance
The compaction strategy is critical for long-running agents. Claude Code keeps the last 12 turns and discards earlier ones. For Zoidberg:
- Implement sliding window compaction on message history
- The `compact_after_turns` should be configurable per agent/session
- The transcript store is separate from the message history — transcript is the full audit log, messages are the active context window
- Consider summarization instead of truncation for Zoidberg's compaction

---

## 11. Configuration and Capability System

### Bootstrap Graph (`bootstrap_graph.py`)

The 7-stage startup sequence reveals the full initialization order:

```
1. top-level prefetch side effects          (MDM, keychain, project scan)
2. warning handler and environment guards   (platform checks)
3. CLI parser and pre-action trust gate     (argument parsing, trust verification)
4. setup() + commands/agents parallel load  (workspace setup + inventory loading IN PARALLEL)
5. deferred init after trust                (plugin/skill/MCP/hooks — only if trusted)
6. mode routing: local / remote / ssh / teleport / direct-connect / deep-link
7. query engine submit loop                 (the actual agent turn loop)
```

Stage 4 is notable: **commands and agents are loaded in parallel** during setup. This is an explicit parallelism point in the bootstrap.

### Deferred Init (`deferred_init.py`)

Trust-gated lazy initialization:

```python
@dataclass(frozen=True)
class DeferredInitResult:
    trusted: bool
    plugin_init: bool      # Plugins loaded only if trusted
    skill_init: bool       # Skills loaded only if trusted
    mcp_prefetch: bool     # MCP connections only if trusted
    session_hooks: bool    # Hooks registered only if trusted
```

### Prefetch (`prefetch.py`)

Three parallel prefetch operations that start during bootstrap:

1. **MDM raw read** — Mobile Device Management policy check
2. **Keychain prefetch** — Credential pre-loading
3. **Project scan** — Workspace file enumeration

### System Init Message (`system_init.py`)

Builds the system prompt that includes:
- Trust status
- Built-in command count
- Loaded tool count
- Startup step enumeration

### Workspace Setup (`setup.py`)

```python
@dataclass(frozen=True)
class WorkspaceSetup:
    python_version: str
    implementation: str
    platform_name: str
    test_command: str = 'python3 -m unittest discover -s tests -v'

    def startup_steps(self) -> tuple[str, ...]:
        return (
            'start top-level prefetch side effects',
            'build workspace context',
            'load mirrored command snapshot',
            'load mirrored tool snapshot',
            'prepare parity audit hooks',
            'apply trust-gated deferred init',
        )
```

### Zoidberg Relevance
The bootstrap graph is directly portable to Go's `init()` pattern or an explicit `Bootstrap()` function. Key patterns:
- **Parallel loading** of commands and agents during setup (use goroutines)
- **Trust-gated deferred init** — don't load plugins/skills/MCP until the trust context is established
- **Prefetch** — start I/O-heavy operations (credential loading, project scanning) early and in parallel
- The system init message pattern ensures the agent's system prompt reflects the actual runtime state

---

## 12. Error Handling and Recovery

### Structured Output Retry (`query_engine.py:161-169`)

```python
def _render_structured_output(self, payload):
    last_error = None
    for _ in range(self.config.structured_retry_limit):  # default: 2
        try:
            return json.dumps(payload, indent=2)
        except (TypeError, ValueError) as exc:
            last_error = exc
            payload = {'summary': ['structured output retry'], 'session_id': self.session_id}
    raise RuntimeError('structured output rendering failed') from last_error
```

Pattern: On JSON serialization failure, retry with a simplified payload. If all retries fail, raise with the original error chained.

### Graceful Stop Reasons

Instead of throwing exceptions, the system uses stop reasons:
- `completed` — normal completion
- `max_turns_reached` — hit turn limit
- `max_budget_reached` — hit token budget

### Tool Execution Fallback (`tools.py:81-86`)

Unknown tools return a `ToolExecution(handled=False)` rather than raising. The caller checks the `handled` flag.

### Zoidberg Relevance
The "stop reason" pattern over exceptions is ideal for Go (which doesn't have exceptions). Return structured results with status codes instead of panicking. The structured retry pattern is good for robustness — useful when formatting agent output for downstream consumption.

---

## 13. Sub-Agent and Parallel Execution Patterns

### Evidence from Tool Snapshot

The `AgentTool` group (14 files) reveals a full sub-agent system:

| File | Purpose |
|------|---------|
| `AgentTool.tsx` | Main agent tool definition |
| `forkSubagent.ts` | Fork a child agent with its own context |
| `runAgent.ts` | Execute an agent |
| `resumeAgent.ts` | Resume a paused agent |
| `agentMemory.ts` | Agent-scoped memory store |
| `agentMemorySnapshot.ts` | Snapshot agent memory for persistence |
| `agentColorManager.ts` | Visual differentiation of concurrent agents |
| `agentDisplay.ts` | Agent status display |
| `agentToolUtils.ts` | Shared utilities |
| `prompt.ts` | Agent prompt construction |
| `loadAgentsDir.ts` | Dynamic agent loading from directory |
| `builtInAgents.ts` | Registry of built-in agents |
| `constants.ts` | Agent system constants |

### Built-in Agents

| Agent | File |
|-------|------|
| `claudeCodeGuideAgent` | Helps users navigate Claude Code itself |
| `exploreAgent` | Exploration/discovery tasks |
| `generalPurposeAgent` | Generic sub-agent |
| `planAgent` | Planning tasks |
| `verificationAgent` | Verification/testing tasks |
| `statuslineSetup` | Status display setup |

### Task System (Parallel Execution)

| Tool | Purpose |
|------|---------|
| `TaskCreateTool` | Create a new parallel task |
| `TaskGetTool` | Get task status/result |
| `TaskListTool` | List all running tasks |
| `TaskOutputTool` | Get task output |
| `TaskStopTool` | Cancel a running task |
| `TaskUpdateTool` | Update task parameters |

### Team/Swarm System

| Tool | Purpose |
|------|---------|
| `TeamCreateTool` | Create a team of agents |
| `TeamDeleteTool` | Delete a team |
| `SendMessageTool` | Send message between agents |

### Coordinator (`coordinator/coordinatorMode.ts`)

A single-file subsystem suggesting a dedicated coordination mode for orchestrating multiple agents.

### From Hooks — Swarm Worker Permission Handler

`hooks/toolPermission/handlers/swarmWorkerHandler.ts` — confirms there's a "swarm worker" concept where agents operate with restricted permissions as part of a swarm.

### Zoidberg Relevance
This is the motherload for Zoidberg's design. Claude Code has:

1. **Sub-agent forking** (`forkSubagent`) — spawning child agents with their own context
2. **Agent lifecycle** — create, run, resume, stop
3. **Agent-scoped memory** — each agent has its own memory that can be snapshotted
4. **Task system** — a full CRUD API for parallel tasks (create/get/list/output/update/stop)
5. **Team system** — creating groups of agents that work together
6. **Inter-agent messaging** — `SendMessageTool` for agent-to-agent communication
7. **Swarm permissions** — workers in a swarm have different (restricted) permissions
8. **Visual differentiation** — `agentColorManager` for showing concurrent agents
9. **Coordinator mode** — dedicated orchestration mode

For Zoidberg in Go:
- `TaskCreateTool` -> `go func()` spawning a goroutine with a task context
- `TaskGetTool` / `TaskOutputTool` -> reading from channels or a task registry
- `TaskStopTool` -> context cancellation
- `SendMessageTool` -> Go channels between agent goroutines
- `TeamCreateTool` -> agent group with shared context
- Agent memory -> agent-scoped state maps
- `forkSubagent` -> `go spawnAgent(parentCtx, childConfig)`

---

## 14. File Watching / Code Indexing

### PortContext (`context.py`)

```python
@dataclass(frozen=True)
class PortContext:
    source_root: Path
    tests_root: Path
    assets_root: Path
    archive_root: Path
    python_file_count: int
    test_file_count: int
    asset_file_count: int
    archive_available: bool
```

Built by scanning the filesystem:

```python
def build_port_context(base=None):
    # Counts all .py files recursively
    python_file_count=sum(1 for path in source_root.rglob('*.py') if path.is_file())
```

### ProjectOnboardingState (`projectOnboardingState.py`)

```python
@dataclass
class ProjectOnboardingState:
    has_readme: bool
    has_tests: bool
    python_first: bool = True
```

### Project Scan Prefetch (`prefetch.py`)

```python
def start_project_scan(root: Path) -> PrefetchResult:
    return PrefetchResult('project_scan', True, f'Scanned project root {root}')
```

### From the TS Archive

Key files in the original codebase suggest deeper indexing:
- `utils/analyzeContext.ts` — Context analysis
- `services/MagicDocs/magicDocs.ts` — Dynamic documentation generation
- `memdir/memoryScan.ts` — Memory directory scanning
- `memdir/findRelevantMemories.ts` — Finding relevant memories for context

### Zoidberg Relevance
The codebase awareness is currently shallow (file counting), but the TS archive reveals deeper patterns: context analysis, memory scanning, and "magic docs" (likely auto-generated documentation based on codebase analysis). For Zoidberg, implement:
- File tree caching with fsnotify watchers
- AST-level indexing for Go/Python/TypeScript files
- Memory directory pattern (`.claude/` equivalent for agent memory)

---

## 15. Hook System

### Evidence from Reference Data

The `hooks` subsystem has **104 modules** — making it one of the largest subsystems. Key files:

**Permission Hooks:**
- `hooks/toolPermission/PermissionContext.ts`
- `hooks/toolPermission/handlers/coordinatorHandler.ts`
- `hooks/toolPermission/handlers/interactiveHandler.ts`
- `hooks/toolPermission/handlers/swarmWorkerHandler.ts`
- `hooks/toolPermission/permissionLogging.ts`

**Notification Hooks (React-style):**
- `useAutoModeUnavailableNotification.ts`
- `useFastModeNotification.tsx`
- `useIDEStatusIndicator.tsx`
- `useLspInitializationNotification.tsx`
- `useMcpConnectivityStatus.tsx`
- `useModelMigrationNotifications.tsx`
- `usePluginAutoupdateNotification.tsx`
- `usePluginInstallationStatus.tsx`
- `useRateLimitWarningNotification.tsx`
- `useStartupNotification.ts`
- `useTeammateShutdownNotification.ts`

**Other Hooks:**
- `hooks/fileSuggestions.ts` — File suggestion hook
- `hooks/unifiedSuggestions.ts` — Unified suggestion system
- `hooks/renderPlaceholder.ts` — Placeholder rendering
- `hooks/useAfterFirstRender.ts` — Post-render lifecycle

### Hooks Schema (`schemas/hooks.ts`)

A single file suggesting hooks have a formal schema definition.

### Cost Hook (`costHook.py`)

The only implemented hook — wraps `CostTracker.record()`:

```python
def apply_cost_hook(tracker, label, units):
    tracker.record(label, units)
    return tracker
```

### Deferred Init Hook Surface (`deferred_init.py`)

```python
session_hooks: bool  # Hooks are only registered if in trusted mode
```

### Zoidberg Relevance
Claude Code has a massive hook system (104 files). The hooks appear to be React-style (`use*` naming), but the pattern translates to Go:
- **Tool permission hooks** — called before tool execution to check/approve
- **Notification hooks** — called when system state changes (rate limits, plugin updates, etc.)
- **Lifecycle hooks** — `useAfterFirstRender` -> `OnFirstTurn`, etc.
- **Suggestion hooks** — `fileSuggestions`, `unifiedSuggestions`

For Zoidberg, implement hooks as:
```go
type Hook interface {
    Name() string
    Phase() HookPhase  // PreTool, PostTool, PreTurn, PostTurn, etc.
    Execute(ctx HookContext) error
}
```

---

## 16. Remote / Multi-Environment Execution

### Runtime Modes (`remote_runtime.py`, `direct_modes.py`)

Five distinct runtime modes beyond local:

```python
# remote_runtime.py
def run_remote_mode(target) -> RuntimeModeReport   # Remote control
def run_ssh_mode(target) -> RuntimeModeReport       # SSH tunnel
def run_teleport_mode(target) -> RuntimeModeReport  # Teleport (resume/create)

# direct_modes.py
def run_direct_connect(target) -> DirectModeReport  # Direct connection
def run_deep_link(target) -> DirectModeReport        # Deep link
```

### Bootstrap Graph Stage 6

```
mode routing: local / remote / ssh / teleport / direct-connect / deep-link
```

### From TS Archive

- `remote/RemoteSessionManager.ts` — Managing remote sessions
- `remote/SessionsWebSocket.ts` — WebSocket-based session transport
- `remote/remotePermissionBridge.ts` — Permission bridging for remote agents
- `remote/sdkMessageAdapter.ts` — Message format adaptation
- `bridge/remoteBridgeCore.ts` — Core bridge for remote connections (31 files total)
- `server/createDirectConnectSession.ts` — Direct connect session creation
- `server/directConnectManager.ts` — Direct connect management

### Zoidberg Relevance
Claude Code supports running agents across environments: local, remote (control), SSH, teleport (session migration), direct-connect, and deep-link. This confirms the need for a transport abstraction in Zoidberg. The remote permission bridge suggests that permissions must be synchronized across environments. For sub-agents running on different machines, this is critical.

---

## 17. Additional Patterns

### Parity Audit System (`parity_audit.py`)

A self-monitoring system that compares the Python port against the TS original:

```python
ARCHIVE_ROOT_FILES = {
    'QueryEngine.ts': 'QueryEngine.py',
    'Task.ts': 'task.py',
    'Tool.ts': 'Tool.py',
    'commands.ts': 'commands.py',
    ...
}
```

Coverage metrics: root file coverage, directory coverage, total file ratio, command/tool entry ratios.

### Skills System (from TS archive)

20 modules including:
- Bundled skills: `batch`, `loop`, `remember`, `verify`, `scheduleRemoteAgents`, `simplify`, `skillify`
- `loadSkillsDir.ts` — Dynamic skill loading from directory
- `mcpSkillBuilders.ts` — Building skills from MCP resources

### Memory System (from TS archive — `memdir/`)

8 modules:
- `memdir.ts` — Memory directory management
- `findRelevantMemories.ts` — Semantic memory retrieval
- `memoryScan.ts` — Scanning for memories
- `memoryAge.ts` — Memory aging/expiry
- `memoryTypes.ts` — Memory type definitions
- `teamMemPaths.ts` / `teamMemPrompts.ts` — Team-shared memory

### MCP Integration

Multiple MCP-related tools and subsystems:
- `MCPTool` — MCP tool execution
- `ListMcpResourcesTool` — Listing MCP resources
- `ReadMcpResourceTool` — Reading MCP resources
- `McpAuthTool` — MCP authentication
- `skills/mcpSkillBuilders.ts` — Building skills from MCP
- `entrypoints/mcp.ts` — MCP entrypoint

---

## Summary: Key Architectural Takeaways for Zoidberg

### 1. Layered Runtime
```
Bootstrap -> Setup -> Route -> Dispatch -> Turn Loop -> Persist
```
Each layer is a distinct concern with clear interfaces.

### 2. Stateless Runtime + Mutable Engine
`PortRuntime` is stateless; `QueryEnginePort` accumulates state per session. This separation makes testing and concurrency much cleaner.

### 3. Turn Loop with Budget + Compaction
The turn loop continues until: stop_reason != completed, max_turns, or budget exceeded. Context compaction keeps the window manageable.

### 4. Two Registries: Commands + Tools
Commands are user-facing; tools are agent-invocable. Both share the same `PortingModule` type but are dispatched differently.

### 5. Sub-Agent System
Full lifecycle: fork, run, resume, stop. Agent-scoped memory. Built-in agent types (explore, plan, verify, general).

### 6. Parallel Task System
Create/get/list/update/output/stop — a CRUD API for concurrent tasks.

### 7. Permission Context Per Execution Mode
Coordinator, interactive, and swarm worker each have different permission handlers.

### 8. Streaming Event Protocol
`message_start` -> `{command,tool}_match` -> `permission_denial` -> `message_delta` -> `message_stop`

### 9. Session Persistence with Replay
Sessions serialize to JSON. TranscriptStore tracks the full history; mutable_messages is the active window.

### 10. Trust-Gated Initialization
Plugins, skills, MCP, and hooks only load after trust is established.
