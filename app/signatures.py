"""
AEGIS signature database.

Every detection rule lives here so it can be audited, extended, and unit-tested
in one place. Rules are deliberately conservative: a finding needs either a
structural proof (magic bytes / file format header) or a strong contextual
signal (a known AI tool's data directory) to reach HIGH or CRITICAL severity.
Name-only matches stay at LOW/MEDIUM so a human reviews them before any action.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# --------------------------------------------------------------------------- #
# Severity / confidence scale
# --------------------------------------------------------------------------- #
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

CATEGORIES = {
    "model_weights": "Model Weights",
    "ghost_copy": "Ghost Copy / Duplicate",
    "masquerade": "Disguised Model File",
    "partial_download": "Orphaned Partial Download",
    "ai_cache": "AI Cache / Data Store",
    "vector_store": "Vector / Embedding Store",
    "agent_config": "Agent / Assistant Config",
    "credential": "AI API Credential",
    "persistence": "Persistence Mechanism",
    "process": "Running AI Process",
    "network": "AI Network Listener",
    "metadata": "AI Metadata / History",
}


# --------------------------------------------------------------------------- #
# 1. Model-weight file formats
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class FormatSig:
    key: str
    label: str
    extensions: tuple[str, ...]
    framework: str


MODEL_FORMATS: tuple[FormatSig, ...] = (
    FormatSig("gguf", "GGUF (llama.cpp)", (".gguf",), "llama.cpp / Ollama / LM Studio"),
    FormatSig("ggml", "GGML legacy", (".ggml", ".ggmlv3"), "llama.cpp (legacy)"),
    FormatSig("safetensors", "SafeTensors", (".safetensors",), "Hugging Face"),
    FormatSig("pytorch", "PyTorch checkpoint", (".pt", ".pth", ".ckpt"), "PyTorch"),
    FormatSig("onnx", "ONNX graph", (".onnx", ".ort"), "ONNX Runtime"),
    FormatSig("tflite", "TensorFlow Lite", (".tflite", ".lite"), "TensorFlow Lite"),
    FormatSig("keras", "Keras / HDF5", (".keras", ".h5", ".hdf5"), "Keras / TensorFlow"),
    FormatSig("tf_savedmodel", "TF SavedModel", (".pb",), "TensorFlow"),
    FormatSig("coreml", "Core ML", (".mlmodel", ".mlpackage", ".mlmodelc"), "Apple Core ML"),
    FormatSig("llamafile", "Llamafile executable", (".llamafile",), "Mozilla llamafile"),
    FormatSig("openvino", "OpenVINO IR", (".xml.bin",), "Intel OpenVINO"),
    FormatSig("mlx", "MLX / NPZ", (".npz",), "Apple MLX / NumPy"),
    FormatSig("paddle", "PaddlePaddle", (".pdparams", ".pdmodel"), "PaddlePaddle"),
    FormatSig("tensorrt", "TensorRT engine", (".engine", ".plan", ".trt"), "NVIDIA TensorRT"),
    FormatSig("lora", "LoRA / adapter", (".lora",), "Fine-tune adapter"),
)

EXT_TO_FORMAT: dict[str, FormatSig] = {
    ext: f for f in MODEL_FORMATS for ext in f.extensions
}

# Generic extensions that are only AI-relevant if the header proves it.
AMBIGUOUS_EXTENSIONS = {".bin", ".model", ".dat", ".weights", ".params", ".pkl", ".pickle", ".joblib"}

# Minimum size before a structurally-valid model file is treated as real weights
# (tiny test tensors / tokenizer stubs are reported at lower severity).
MODEL_MIN_BYTES = 1 * 1024 * 1024  # 1 MiB


# --------------------------------------------------------------------------- #
# 2. Magic-byte / header signatures (format proven from content, not name)
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class MagicSig:
    key: str
    label: str
    offset: int
    magic: bytes


MAGIC_SIGNATURES: tuple[MagicSig, ...] = (
    MagicSig("gguf", "GGUF", 0, b"GGUF"),
    MagicSig("ggml", "GGML", 0, b"lmgg"),          # 'ggml' little-endian
    MagicSig("ggml", "GGJT", 0, b"tjgg"),          # 'ggjt' little-endian
    MagicSig("ggml", "GGLA", 0, b"algg"),          # LoRA ggml
    MagicSig("keras", "HDF5", 0, b"\x89HDF\r\n\x1a\n"),
    MagicSig("tflite", "TFLite FlatBuffer", 4, b"TFL3"),
    MagicSig("pickle", "Python pickle (v2+)", 0, b"\x80\x02"),
    MagicSig("pickle", "Python pickle (v4)", 0, b"\x80\x04"),
    MagicSig("pickle", "Python pickle (v5)", 0, b"\x80\x05"),
    MagicSig("numpy", "NumPy array", 0, b"\x93NUMPY"),
)

ZIP_MAGIC = b"PK\x03\x04"
# Strings found inside a PyTorch zip archive's central directory / filenames.
PYTORCH_ZIP_MARKERS = (b"data.pkl", b"/data/0", b"version", b"byteorder")
ONNX_MARKERS = (b"onnx", b"ir_version", b"producer_name", b"pytorch", b"tf2onnx", b"skl2onnx")


# --------------------------------------------------------------------------- #
# 3. Known AI tool data / cache directories (relative to a user home)
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class DirSig:
    rel: str            # path relative to a home dir (forward slashes)
    product: str
    category: str
    severity: str
    note: str = ""


KNOWN_AI_DIRS: tuple[DirSig, ...] = (
    # Local model runtimes / model caches
    DirSig(".ollama", "Ollama", "ai_cache", "high", "Local LLM runtime: models, manifests, keys"),
    DirSig(".lmstudio", "LM Studio", "ai_cache", "high", "Local LLM app: models and chats"),
    DirSig(".cache/lm-studio", "LM Studio", "ai_cache", "high"),
    DirSig(".cache/huggingface", "Hugging Face", "ai_cache", "high", "Hub model/dataset cache"),
    DirSig(".huggingface", "Hugging Face", "credential", "medium", "Legacy token location"),
    DirSig(".cache/torch", "PyTorch Hub", "ai_cache", "medium"),
    DirSig(".cache/whisper", "OpenAI Whisper", "ai_cache", "medium"),
    DirSig(".cache/gpt4all", "GPT4All", "ai_cache", "high"),
    DirSig(".local/share/nomic.ai", "GPT4All", "ai_cache", "high"),
    DirSig(".cache/llama.cpp", "llama.cpp", "ai_cache", "high"),
    DirSig(".cache/vllm", "vLLM", "ai_cache", "high"),
    DirSig(".cache/mlx", "Apple MLX", "ai_cache", "medium"),
    DirSig(".jan", "Jan", "ai_cache", "high"),
    DirSig("jan", "Jan", "ai_cache", "medium"),
    DirSig(".keras/models", "Keras", "ai_cache", "medium"),
    DirSig(".EasyOCR", "EasyOCR", "ai_cache", "low"),
    DirSig(".cache/sentence_transformers", "Sentence-Transformers", "ai_cache", "medium"),
    DirSig(".cache/clip", "OpenAI CLIP", "ai_cache", "medium"),
    DirSig(".cache/stable-diffusion", "Stable Diffusion", "ai_cache", "medium"),
    DirSig(".koboldcpp", "KoboldCpp", "ai_cache", "high"),
    DirSig(".textgen", "text-generation-webui", "ai_cache", "high"),
    DirSig(".local/share/open-webui", "Open WebUI", "ai_cache", "high"),
    DirSig(".open-webui", "Open WebUI", "ai_cache", "high"),
    DirSig(".localai", "LocalAI", "ai_cache", "high"),
    # Vector / embedding stores
    DirSig(".chroma", "ChromaDB", "vector_store", "medium"),
    DirSig(".cache/chroma", "ChromaDB", "vector_store", "medium"),
    DirSig(".lancedb", "LanceDB", "vector_store", "medium"),
    DirSig(".qdrant", "Qdrant", "vector_store", "medium"),
    # Assistants / agents / coding copilots
    DirSig(".claude", "Claude Code", "agent_config", "medium", "Agent config, memory, history"),
    DirSig(".config/Claude", "Claude Desktop", "agent_config", "medium"),
    DirSig("Library/Application Support/Claude", "Claude Desktop (macOS)", "agent_config", "medium"),
    DirSig("AppData/Roaming/Claude", "Claude Desktop (Windows)", "agent_config", "medium"),
    DirSig(".config/github-copilot", "GitHub Copilot", "agent_config", "medium"),
    DirSig(".cursor", "Cursor", "agent_config", "medium"),
    DirSig(".config/Cursor", "Cursor", "agent_config", "medium"),
    DirSig(".continue", "Continue.dev", "agent_config", "medium"),
    DirSig(".codeium", "Codeium / Windsurf", "agent_config", "medium"),
    DirSig(".windsurf", "Windsurf", "agent_config", "medium"),
    DirSig(".tabnine", "Tabnine", "agent_config", "medium"),
    DirSig(".aider", "Aider", "agent_config", "medium"),
    DirSig(".codex", "OpenAI Codex CLI", "agent_config", "medium"),
    DirSig(".gemini", "Gemini CLI", "agent_config", "medium"),
    DirSig(".openai", "OpenAI CLI", "credential", "high"),
    DirSig(".config/openai", "OpenAI CLI", "credential", "high"),
    DirSig(".autogpt", "AutoGPT", "agent_config", "high", "Autonomous agent workspace"),
    DirSig("Auto-GPT", "AutoGPT", "agent_config", "high", "Autonomous agent workspace"),
    DirSig(".crewai", "CrewAI", "agent_config", "high", "Multi-agent framework state"),
    DirSig(".langchain", "LangChain", "agent_config", "medium"),
    DirSig(".openhands", "OpenHands", "agent_config", "high", "Autonomous coding agent"),
    DirSig(".mcp", "Model Context Protocol", "agent_config", "medium", "MCP server registry"),
    DirSig(".config/chatgpt", "ChatGPT Desktop", "agent_config", "medium"),
    DirSig("Library/Application Support/com.openai.chat", "ChatGPT Desktop (macOS)", "agent_config", "medium"),
    DirSig("AppData/Local/Ollama", "Ollama (Windows)", "ai_cache", "high"),
    DirSig("AppData/Local/Programs/Ollama", "Ollama (Windows)", "ai_cache", "high"),
    DirSig("AppData/Roaming/LM Studio", "LM Studio (Windows)", "ai_cache", "high"),
    DirSig("AppData/Local/nomic.ai", "GPT4All (Windows)", "ai_cache", "high"),
)

# System-wide locations (relative to scan root, i.e. the host filesystem root).
KNOWN_SYSTEM_DIRS: tuple[DirSig, ...] = (
    DirSig("usr/share/ollama", "Ollama (system)", "ai_cache", "high"),
    DirSig("var/lib/ollama", "Ollama (system)", "ai_cache", "high"),
    DirSig("opt/ollama", "Ollama", "ai_cache", "high"),
    DirSig("opt/lm-studio", "LM Studio", "ai_cache", "high"),
    DirSig("opt/vllm", "vLLM", "ai_cache", "high"),
    DirSig("opt/localai", "LocalAI", "ai_cache", "high"),
    DirSig("usr/local/share/ollama", "Ollama", "ai_cache", "high"),
    DirSig("ProgramData/Ollama", "Ollama (Windows)", "ai_cache", "high"),
)

# Filenames that are strong indicators even outside known dirs.
AI_MARKER_FILES: dict[str, tuple[str, str, str]] = {
    # name: (category, severity, description)
    "chroma.sqlite3": ("vector_store", "medium", "ChromaDB vector database"),
    "faiss.index": ("vector_store", "medium", "FAISS vector index"),
    "index.faiss": ("vector_store", "medium", "FAISS vector index"),
    "docstore.json": ("vector_store", "low", "LlamaIndex document store"),
    "vector_store.json": ("vector_store", "low", "LlamaIndex vector store"),
    "adapter_config.json": ("model_weights", "medium", "PEFT / LoRA adapter config"),
    "adapter_model.safetensors": ("model_weights", "high", "PEFT / LoRA adapter weights"),
    "tokenizer.model": ("model_weights", "low", "SentencePiece tokenizer"),
    "tokenizer.json": ("metadata", "low", "HF tokenizer definition"),
    "generation_config.json": ("metadata", "low", "HF generation config"),
    "Modelfile": ("agent_config", "medium", "Ollama Modelfile (model build recipe)"),
    "mcp.json": ("agent_config", "medium", "MCP server configuration"),
    "claude_desktop_config.json": ("agent_config", "medium", "Claude Desktop MCP config"),
    ".aider.chat.history.md": ("metadata", "low", "Aider chat history"),
    ".aider.conf.yml": ("agent_config", "low", "Aider config"),
    "CLAUDE.md": ("agent_config", "low", "Claude Code project memory"),
    "AGENTS.md": ("agent_config", "low", "Coding-agent instructions"),
    ".cursorrules": ("agent_config", "low", "Cursor rules"),
}

# HF config.json is only AI if it carries model-architecture keys.
HF_CONFIG_KEYS = ("architectures", "model_type", "hidden_size", "num_attention_heads", "vocab_size")

# Partial / in-flight download suffixes (ghost fragments of interrupted pulls).
PARTIAL_SUFFIXES = (".incomplete", ".partial", ".part", ".download", ".crdownload", "-partial", ".tmp")


# --------------------------------------------------------------------------- #
# 4. AI API credential patterns (values are always redacted in output)
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class SecretSig:
    key: str
    provider: str
    pattern: re.Pattern
    severity: str = "high"


SECRET_SIGNATURES: tuple[SecretSig, ...] = (
    SecretSig("anthropic", "Anthropic", re.compile(rb"sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,}"), "critical"),
    SecretSig("openai_proj", "OpenAI", re.compile(rb"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}"), "critical"),
    SecretSig("openai_legacy", "OpenAI", re.compile(rb"\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b"), "critical"),
    SecretSig("huggingface", "Hugging Face", re.compile(rb"\bhf_[A-Za-z0-9]{34,}\b"), "high"),
    SecretSig("groq", "Groq", re.compile(rb"\bgsk_[A-Za-z0-9]{48,}\b"), "high"),
    SecretSig("replicate", "Replicate", re.compile(rb"\br8_[A-Za-z0-9]{37,}\b"), "high"),
    SecretSig("xai", "xAI", re.compile(rb"\bxai-[A-Za-z0-9]{70,}\b"), "high"),
    SecretSig("perplexity", "Perplexity", re.compile(rb"\bpplx-[A-Za-z0-9]{40,}\b"), "high"),
    SecretSig("google_ai", "Google AI Studio", re.compile(rb"(?:GEMINI|GOOGLE_AI|GOOGLE_GENAI)[A-Z_]*\s*[=:]\s*['\"]?AIza[0-9A-Za-z_\-]{35}"), "high"),
    SecretSig("env_assign", "Generic AI env var", re.compile(
        rb"\b(?:OPENAI|ANTHROPIC|CLAUDE|MISTRAL|COHERE|TOGETHER|DEEPSEEK|FIREWORKS|OPENROUTER|HUGGINGFACEHUB|HF)_(?:API_)?(?:KEY|TOKEN)\s*[=:]\s*['\"]?[A-Za-z0-9_\-]{20,}"), "high"),
)

# Only content-scan small text-like files for secrets.
SECRET_SCAN_MAX_BYTES = 512 * 1024
SECRET_SCAN_NAMES = {
    ".env", ".env.local", ".env.development", ".env.production", ".bashrc", ".zshrc",
    ".bash_profile", ".profile", ".zprofile", "config.json", "settings.json", "credentials",
    "credentials.json", "token", "config.yaml", "config.yml", "config.toml", ".netrc",
    "auth.json", "secrets.json", "secrets.toml", ".npmrc", "docker-compose.yml",
    "docker-compose.yaml", "compose.yaml",
}
SECRET_SCAN_EXTS = {".env", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".sh", ".ps1", ".py", ".txt"}


# --------------------------------------------------------------------------- #
# 5. Persistence locations + AI process / launcher indicators
# --------------------------------------------------------------------------- #
AI_PROCESS_PATTERNS = re.compile(
    r"(ollama|llama[-_.]?server|llama[-_.]?cpp|llamafile|lm[-_ ]?studio|\blms\b|vllm|"
    r"text[-_]generation|koboldcpp|localai|gpt4all|\bjan\b|open[-_]?webui|"
    r"tabbyml|exllama|text-generation-launcher|tritonserver|autogpt|auto[-_]gpt|crewai|babyagi|agentgpt|"
    r"openhands|open[-_]?interpreter|\baider\b|comfyui|stable[-_]?diffusion|"
    r"whisper(?:\.cpp)?|mlx_lm|lmdeploy|sglang|torchserve|"
    r"claude|copilot-language-server|codeium[-_]?language[-_]?server)",
    re.IGNORECASE,
)

# Stricter pattern for grepping launcher/persistence file *contents* (avoids
# common English words; requires an executable-looking token).
AI_LAUNCHER_PATTERN = re.compile(
    rb"(ollama\s+(?:serve|run|pull)|llama[-_]server|llamafile|\blms\s+server|vllm(?:\.entrypoints|\s+serve)|"
    rb"text-generation-launcher|koboldcpp|local-ai|gpt4all|open-webui|autogpt|crewai|babyagi|"
    rb"openhands|interpreter\s+--|comfyui|mlx_lm\.server|lmdeploy\s+serve|sglang\.launch_server|"
    rb"torchserve|\bclaude\s+(?:-p|--print|code)|\baider\b)",
    re.IGNORECASE,
)

# Processes we must never touch even if they match a pattern.
PROCESS_ALLOWLIST = re.compile(r"^(aegis|uvicorn|python3? -m app|systemd|init|kthreadd|dockerd|containerd)", re.I)

# Relative to scan root.
PERSISTENCE_LOCATIONS: tuple[tuple[str, str], ...] = (
    ("etc/systemd/system", "systemd unit"),
    ("usr/lib/systemd/system", "systemd unit"),
    ("lib/systemd/system", "systemd unit"),
    ("etc/cron.d", "cron job"),
    ("etc/cron.hourly", "cron job"),
    ("etc/cron.daily", "cron job"),
    ("var/spool/cron", "user crontab"),
    ("var/spool/cron/crontabs", "user crontab"),
    ("etc/crontab", "system crontab"),
    ("etc/init.d", "SysV init script"),
    ("etc/rc.local", "rc.local"),
    ("Library/LaunchDaemons", "launchd daemon"),
    ("Library/LaunchAgents", "launchd agent"),
    ("ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp", "Windows startup"),
    ("Windows/System32/Tasks", "Windows scheduled task"),
)
# Relative to each home dir.
USER_PERSISTENCE_LOCATIONS: tuple[tuple[str, str], ...] = (
    (".config/systemd/user", "systemd user unit"),
    (".config/autostart", "XDG autostart"),
    ("Library/LaunchAgents", "launchd user agent"),
    ("AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup", "Windows user startup"),
)


# --------------------------------------------------------------------------- #
# 6. Network: default ports of local AI inference servers
# --------------------------------------------------------------------------- #
AI_PORTS: dict[int, str] = {
    11434: "Ollama API",
    1234: "LM Studio server",
    8080: "llama.cpp server / LocalAI (common default)",
    5001: "KoboldCpp",
    7860: "Gradio UI (text-gen-webui / SD WebUI)",
    7861: "Gradio UI (alt)",
    8188: "ComfyUI",
    4891: "GPT4All API",
    1337: "Jan API",
    3000: "Open WebUI (common default)",
    8000: "vLLM / TGI (common default)",
    8001: "Triton gRPC",
    30000: "SGLang",
    23333: "LMDeploy",
    5000: "text-generation-webui API (legacy)",
}
# Ports that are commonly used by non-AI software too -> lower severity unless the
# owning process also matches an AI pattern.
AMBIGUOUS_PORTS = {8080, 3000, 8000, 5000}


# --------------------------------------------------------------------------- #
# 7. Outbound AI service endpoints (used to build the network blocklist)
# --------------------------------------------------------------------------- #
AI_ENDPOINTS: dict[str, tuple[str, ...]] = {
    "OpenAI": ("api.openai.com", "chat.openai.com", "chatgpt.com", "ab.chatgpt.com", "cdn.oaistatic.com", "files.oaiusercontent.com"),
    "Anthropic": ("api.anthropic.com", "claude.ai", "statsig.anthropic.com", "console.anthropic.com"),
    "Google AI": ("generativelanguage.googleapis.com", "gemini.google.com", "aistudio.google.com", "bard.google.com"),
    "Microsoft Copilot": ("copilot.microsoft.com", "sydney.bing.com", "api.githubcopilot.com", "copilot-proxy.githubusercontent.com", "origin-tracker.githubusercontent.com"),
    "Hugging Face": ("huggingface.co", "cdn-lfs.huggingface.co", "cdn-lfs.hf.co", "cas-bridge.xethub.hf.co", "api-inference.huggingface.co"),
    "Ollama Registry": ("registry.ollama.ai", "ollama.com"),
    "Mistral": ("api.mistral.ai", "chat.mistral.ai"),
    "Cohere": ("api.cohere.ai", "api.cohere.com"),
    "Perplexity": ("api.perplexity.ai", "www.perplexity.ai"),
    "xAI": ("api.x.ai", "grok.com"),
    "DeepSeek": ("api.deepseek.com", "chat.deepseek.com"),
    "Groq": ("api.groq.com",),
    "Together": ("api.together.xyz", "api.together.ai"),
    "Replicate": ("api.replicate.com", "replicate.delivery"),
    "OpenRouter": ("openrouter.ai",),
    "Fireworks": ("api.fireworks.ai",),
    "Codeium / Windsurf": ("server.codeium.com", "inference.codeium.com"),
    "Cursor": ("api2.cursor.sh", "api3.cursor.sh", "repo42.cursor.sh"),
    "Tabnine": ("api.tabnine.com",),
}


# --------------------------------------------------------------------------- #
# 8. Scan exclusions — never descend into these (relative to scan root)
# --------------------------------------------------------------------------- #
DEFAULT_EXCLUDES = (
    "proc", "sys", "dev", "run", "snap", "var/lib/docker", "var/lib/containerd",
    "System/Volumes", "private/var/vm", "Windows/WinSxS", "$Recycle.Bin",
    "System Volume Information", "lost+found",
)
# Directory *names* skipped anywhere (huge, never contain user AI data on their own).
SKIP_DIR_NAMES = {".git", "node_modules", "__pycache__", ".Trash-1000"}
