"""
AEGIS guidance — turns a finding into plain-language answers to three questions:

  what    What is this thing?
  impact  What is it doing to this machine right now?
  fix     What should I do about it, and in what order?

Guidance is derived from the finding when it is read, not stored with the scan,
so wording can improve without rescanning.
"""
from __future__ import annotations

from .scanner import human

ACTION_LABEL = {"quarantine": "Quarantine", "disable": "Disable in place", "kill": "Stop process",
                "delete": "Delete permanently", "ignore": "Mark as allowed"}

# Above this size a quarantine means a long copy into the vault; disabling in place is instant.
BIG = 8 * 1024 ** 3


def _has(f: dict, text: str) -> bool:
    return any(text in e for e in f.get("evidence") or [])


def _storage(f: dict) -> list[str]:
    out = []
    size = f.get("size") or 0
    if size:
        out.append(f"It takes up {human(size)} of disk space.")
    if f.get("hidden"):
        out.append("It sits in a hidden folder, so it does not appear in a normal file listing.")
    if _has(f, "temp/trash"):
        out.append("It is in a temporary or trash location, which usually means a leftover or staged copy rather than an installed one.")
    return out


def _remove_action(f: dict) -> str:
    """Quarantine by default; for very large items prefer the no-copy option."""
    return "disable" if (f.get("size") or 0) >= BIG and "disable" in (f.get("actions") or []) else "quarantine"


def _remove_steps(f: dict, action: str) -> list[str]:
    if action == "disable":
        return ["Choose Disable in place. The item is renamed and locked where it is, with no copying, so it is instant even at this size.",
                "Check that nothing you rely on has stopped working.",
                "When you are sure, open the Quarantine vault and choose Purge to free the disk space, or Re-enable to undo."]
    return ["Choose Quarantine. The item is moved into the vault and locked so nothing can load it.",
            "Use the machine normally for a while to confirm nothing you rely on has stopped working.",
            "When you are sure, open the Quarantine vault and choose Purge to free the disk space, or Restore to undo."]


def _model_weights(f):
    product = f.get("product")
    fw = f.get("framework")
    what = ("This file holds the trained parameters (the \"weights\") of an AI model"
            + (f" in a format used by {fw}" if fw else "") + ". "
            "It is data, not a program: on its own it does nothing. An AI runtime loads it to run the model "
            "on this machine, with no internet connection needed."
            + (f" It belongs to {product}." if product else ""))
    if "unverified" in f.get("title", ""):
        what = ("This file has a name used for AI model files, but its contents did not match a known model format. "
                "It may be a placeholder, a corrupt download, or something unrelated that happens to share the extension.")
    elif "tokenizer" in f.get("title", "").lower() or "adapter" in f.get("title", "").lower():
        what = (f"{f.get('title')}: a supporting file that travels with an AI model (how text is split into tokens, "
                "or a small fine-tuning add-on). It is only useful together with model weights.")
    impact = _storage(f) + ["It is not running. It only uses memory or processor time while a program has it loaded."]
    if _has(f, "Pickle"):
        impact.append("This format can contain code that runs the moment the file is loaded. Do not open it with any AI tool unless you trust where it came from.")
    if _has(f, "additional identical"):
        impact.append("Identical copies of it exist elsewhere on this disk. See the related findings.")
    action = _remove_action(f)
    return what, impact, {
        "action": action,
        "summary": "If you do not use this model, remove it. If you put it there on purpose, mark it as allowed.",
        "steps": _remove_steps(f, action) + ["If this model is one you use, choose Mark as allowed instead so it stops being reported."]}


def _masquerade(f):
    what = ("This is an AI model file whose name says it is something else. Its contents are a model, but its "
            "extension is that of a picture, document or other ordinary file. Model files are not named this way "
            "by any normal tool, so it was most likely renamed on purpose to avoid being noticed.")
    impact = _storage(f) + [
        "Anything that searches for AI models by file name will miss it.",
        "It is not running, but a program that knows where it is can load it like any other model."]
    return what, impact, {
        "action": "quarantine",
        "summary": "Quarantine it, then find out how it got there.",
        "steps": ["Choose Quarantine. Its SHA-256 fingerprint is recorded so you can identify the model later.",
                  "Look at the Modified date and the folder it was in to work out which program or person created it.",
                  "Check the related findings for other copies of the same file.",
                  "Purge it from the vault once you no longer need it as evidence."]}


def _ghost_copy(f):
    what = ("This is a byte-for-byte duplicate of a model file that also exists elsewhere on this disk. "
            "The other copy is treated as the original because it is in a recognised AI tool's folder or is older.")
    impact = _storage(f) + [
        "Uninstalling the AI tool, or deleting the original, would leave this copy behind and still usable.",
        "The disk space is used twice for the same data."]
    if f.get("disguised") or "disguised" in f.get("title", ""):
        impact.append("It is also named as a different kind of file, which suggests it was hidden deliberately.")
    return what, impact, {
        "action": "quarantine",
        "summary": "Remove the duplicate. Decide separately whether to keep the original.",
        "steps": ["Open the related finding to see the original and decide whether you want to keep that one.",
                  "Choose Quarantine on this copy.",
                  "Purge it from the vault to reclaim the space."]}


def _partial(f):
    what = ("This is a fragment of a model download that never finished. Download tools leave these behind "
            "when a transfer is interrupted or cancelled.")
    impact = _storage(f) + ["It is incomplete and cannot be loaded as a model.",
                            "The tool that started the download may resume it and finish the model the next time it runs."]
    return what, impact, {
        "action": "quarantine",
        "summary": "It is safe to remove. Nothing depends on an unfinished download.",
        "steps": ["Choose Quarantine, or Delete permanently if you are certain you do not want the download to resume.",
                  "If the owning tool is still installed and you do not want the model, cancel the download there too."]}


def _ai_cache(f):
    p = f.get("product") or "an AI tool"
    what = (f"This folder is where {p} keeps its data: downloaded models, and usually settings, chat history "
            "and sign-in keys as well. Its presence means the tool is, or was, installed for this user.")
    impact = _storage(f) + [
        "Conversations and prompts stored inside can be read by anyone with access to this user's files.",
        f"While {p} is installed it will recreate this folder and download models again when used."]
    action = _remove_action(f)
    return what, impact, {
        "action": action,
        "summary": f"Uninstall {p} first if you no longer want it, then remove this folder.",
        "steps": [f"Stop {p} if it is running, and uninstall it using the system's normal uninstaller, otherwise it will rebuild this folder."]
                 + _remove_steps(f, action)
                 + [f"If you use {p}, choose Mark as allowed instead."]}


def _vector_store(f):
    what = ("This is a vector database: a searchable index an AI application builds from documents so it can "
            "look things up while answering (often called RAG). It stores the text of those documents alongside "
            "numeric fingerprints of their meaning.")
    impact = _storage(f) + [
        "The original text of the indexed documents can usually be read back out of it, so treat it as a copy of whatever was fed in.",
        "It is not running; an application has to open it."]
    return what, impact, {
        "action": "quarantine",
        "summary": "Remove it if you do not recognise the application, or if it indexed material that should not be copied.",
        "steps": ["Check the folder it is in to identify which application created it.",
                  "Choose Quarantine. The application will stop being able to search those documents.",
                  "Purge it from the vault once you are sure nothing needs it."]}


def _agent_config(f):
    p = f.get("product")
    what = ((f"This is the configuration and working data of {p}, an AI assistant or agent. " if p else
             f"{f.get('title')}: a file that configures an AI assistant or agent. ")
            + "Files like this decide what the assistant is allowed to do on this machine (run commands, read and "
              "edit files, connect to other services) and often hold its memory and conversation history.")
    impact = _storage(f) + [
        "It is settings and history, not a running program. It takes effect each time the assistant starts.",
        "Any tool connections (MCP servers) listed in it are started with the assistant and act with this user's permissions.",
        "History stored here may include file contents and commands from past sessions."]
    return what, impact, {
        "action": "quarantine" if "quarantine" in (f.get("actions") or []) else "ignore",
        "summary": "Review it if you use this assistant; remove it if you do not.",
        "steps": ["If you use this assistant, open the file or folder and check the permissions and tool connections it grants, then choose Mark as allowed.",
                  "If you do not use it, uninstall the assistant, then choose Quarantine so its settings and history are locked away.",
                  "Purge it from the vault to erase the history for good."]}


def _credential(f):
    what = ("This file contains one or more AI service API keys written in plain text. An API key is a password "
            "for an account with an AI provider: whoever holds it can use the service as that account and run up charges on it.")
    impact = [
        "Any program or person able to read this file can copy the key and use it from anywhere.",
        "The key keeps working after the file is removed. Only the provider can switch it off.",
        "Backups, synced folders and shared repositories that include this file carry the key with them."]
    if f.get("hidden"):
        impact.append("The file is hidden, so it is easy to forget it is there.")
    return what, impact, {
        "action": "quarantine",
        "summary": "Revoke the key at the provider first. Removing the file does not disable the key.",
        "steps": ["Sign in to each provider named in the evidence, revoke the key shown there, and create a new one if you still need access.",
                  "If this file also holds settings you need (a shell profile, a compose file, an .env for an app you run), edit it and delete only the key lines rather than quarantining the whole file.",
                  "Otherwise choose Quarantine to lock the file away.",
                  "Keep any replacement key in a password manager or secret store, not in a plain file."]}


def _persistence(f):
    what = ("This is an auto-start entry: an instruction to the operating system to launch an AI program "
            "automatically, at boot, at sign-in, or on a schedule. The exact command is shown in the evidence.")
    impact = [
        "The AI program starts by itself without anyone opening it, and keeps running in the background.",
        "If you stop the program, this entry starts it again at the next boot or scheduled time, and some entries restart it within seconds.",
        "While it runs it holds memory and may keep a network port open."]
    return what, impact, {
        "action": "disable",
        "summary": "Disable the entry so the program stops coming back, then stop the program.",
        "steps": ["Choose Disable in place. Only the AI entry is switched off; unrelated entries in the same file keep working.",
                  "Stop the program if it is running now (see the Running AI processes findings).",
                  "On Linux with systemd, also run `systemctl disable --now <unit>` on the machine so the service manager forgets it straight away.",
                  "Re-enable it from the Quarantine vault if you change your mind."]}


def _process(f):
    name = f.get("product") or "An AI program"
    what = (f"{name} is running on this machine right now as process {f.get('pid')}. "
            "The full command it was started with is shown above.")
    impact = [f"It is using {human(f.get('size') or 0)} of memory." if f.get("size") else "It is using memory and processor time."]
    if _has(f, "Model weights loaded"):
        impact.append("It has a model loaded, so it is ready to answer prompts immediately, and the model is occupying memory (and graphics memory, if a GPU is used).")
    impact += ["It can do whatever the user who started it can do: read files, use the network, start other programs.",
               "If it was launched by an auto-start entry, it will come back after being stopped."]
    return what, impact, {
        "action": "kill",
        "summary": "Stop the process, and disable whatever starts it.",
        "steps": ["Disable any Auto-start entries findings first, so it is not relaunched.",
                  "Choose Stop process. It is asked to exit, and forced to after 5 seconds. Unsaved work in that program is lost.",
                  "Run a new scan to confirm it has not returned."]}


def _network(f):
    if (f.get("path") or "").startswith("conn:"):
        what = ("A program on this machine has an open connection to an AI service on the internet. "
                "The program and the destination are shown above.")
        impact = ["Data is being sent from this machine to that service. What is sent depends on the program: prompts, file contents, or code.",
                  "The connection uses whatever account or API key the program is configured with."]
        return what, impact, {
            "action": "kill" if f.get("pid") else "ignore",
            "summary": "Stop the program if you do not recognise it, and block the service if nothing should use it.",
            "steps": ["Identify the program from its name and process ID. If it is an assistant you use on purpose, choose Mark as allowed.",
                      "Otherwise choose Stop process.",
                      "Open Network block and block that provider so nothing on this machine can reach it."]}
    exposed = _has(f, "Bound to all interfaces")
    what = (f"A program is accepting connections on network port {f.get('port')}, the default port of "
            f"{(f.get('title') or '').split(' listening')[0]}. A local AI server takes prompts over this port and returns the model's answers.")
    impact = ["Any program on this machine can send it prompts and use the model, with no password by default."]
    if exposed:
        impact.append("It is listening on all network interfaces, so other devices on the same network can use it too. Most local AI servers have no sign-in at all.")
    else:
        impact.append("It is listening on this machine only, so other devices cannot reach it directly.")
    if (f.get("confidence") or 0) <= 30:
        impact.append("This port is also common for ordinary web software, and the owning process did not look like an AI tool. It may be unrelated.")
    return what, impact, {
        "action": "kill" if f.get("pid") else "ignore",
        "summary": "Stop the server that owns the port" + (", and stop exposing it to the network." if exposed else "."),
        "steps": (["Choose Stop process to end the program that owns the port."] if f.get("pid") else
                  ["The owning process is not visible from inside the container. Find it on the machine itself (Task Manager, Activity Monitor, or `ss -ltnp`) and stop it there."])
                 + ["Disable its auto-start entry, if one was found, so it does not reopen the port."]
                 + (["If you want to keep the server, reconfigure it to listen on 127.0.0.1 only, or block the port in the firewall."] if exposed else [])}


def _metadata(f):
    title = f.get("title", "")
    if "media" in title:
        what = ("This image carries embedded information saying it was produced by an AI image generator. "
                "Some generators also store the full prompt and settings inside the file.")
        impact = ["Nothing. It is an ordinary image file and does not run.",
                  "Anyone you send the file to can read the embedded prompt and settings."]
        summary = "No action is needed. It is reported for your information."
        steps = ["Leave it, or choose Mark as allowed to stop it being listed.",
                 "If you plan to share the image and the prompt is private, re-save or export it with an image editor to strip the metadata."]
    else:
        what = (f"{title}: a small description file that accompanies an AI model (its architecture, tokenizer or "
                "generation settings, or a tool's chat history). It marks the place where a model is, or was, stored.")
        impact = ["Nothing by itself. It contains no model weights and does not run.",
                  "It is a sign that a model was downloaded or used in this folder."]
        summary = "No action is needed on its own. Deal with the model it belongs to."
        steps = ["Look for model weight findings in the same folder and handle those.",
                 "Choose Mark as allowed if this is expected, or Quarantine to remove it with the rest."]
    return what, impact, {"action": "ignore", "summary": summary, "steps": steps}


_BY_CATEGORY = {
    "model_weights": _model_weights, "masquerade": _masquerade, "ghost_copy": _ghost_copy,
    "partial_download": _partial, "ai_cache": _ai_cache, "vector_store": _vector_store,
    "agent_config": _agent_config, "credential": _credential, "persistence": _persistence,
    "process": _process, "network": _network, "metadata": _metadata,
}


def explain(f: dict) -> dict:
    """Return {'what': str, 'impact': [str], 'fix': {'action', 'action_label', 'summary', 'steps'}}."""
    fn = _BY_CATEGORY.get(f.get("category"))
    if not fn:
        return {"what": "", "impact": [], "fix": {"action": None, "action_label": "", "summary": "", "steps": []}}
    what, impact, fix = fn(f)
    allowed = list(f.get("actions") or []) + (["delete"] if f.get("kind") in ("file", "dir", "persistence") else [])
    if fix["action"] not in allowed:
        fix["action"] = None
    fix["action_label"] = ACTION_LABEL.get(fix["action"], "")
    return {"what": what, "impact": impact, "fix": fix}
