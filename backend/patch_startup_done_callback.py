"""
Adds a done-callback to the ALREADY-PATCHED startup hook, so that if the
queue worker task ever dies from an unhandled exception again, it logs a
CRITICAL line instead of vanishing silently (which is what happened during
the load test — the task died after item #1 with zero visible errors).

Usage:
    python3 patch_startup_done_callback.py /home/kali/VigilanceAI-Autonomous_Security_survilance/backend/main.py
"""
import sys

OLD = '''@app.on_event("startup")
async def _start_background_workers():
    asyncio.create_task(start_queue_worker())'''

NEW = '''def _log_worker_death(task):
    if task.cancelled():
        return
    exc = task.exception()
    if exc is not None:
        logger.critical(f"Classification queue worker task died: {exc}", exc_info=exc)

@app.on_event("startup")
async def _start_background_workers():
    worker_task = asyncio.create_task(start_queue_worker())
    worker_task.add_done_callback(_log_worker_death)'''


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 patch_startup_done_callback.py <path-to-main.py>")
        sys.exit(1)

    path = sys.argv[1]
    with open(path, "r") as f:
        content = f.read()

    if "_log_worker_death" in content:
        print("Already applied — nothing to do.")
        return

    if OLD not in content:
        print("ERROR: expected old startup hook text not found. Paste the current "
              "@app.on_event(\"startup\") block and I'll adjust.")
        sys.exit(1)

    backup_path = path + ".bak_before_done_callback_patch"
    with open(backup_path, "w") as f:
        f.write(content)
    print(f"Backup written to {backup_path}")

    new_content = content.replace(OLD, NEW, 1)
    with open(path, "w") as f:
        f.write(new_content)

    print(f"Patched {path} successfully.")


if __name__ == "__main__":
    main()
