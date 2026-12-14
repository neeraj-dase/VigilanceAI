"""
Adds the startup event that launches the classification queue worker,
right after `app = FastAPI(...)`.

Usage:
    python3 patch_startup_hook.py /home/kali/VigilanceAI-Autonomous_Security_survilance/backend/main.py
"""
import sys

ANCHOR = 'app = FastAPI(title="Vigilance AI", version="1.0.0")'

ADDITION = '''app = FastAPI(title="Vigilance AI", version="1.0.0")

from classification_queue_worker import start_queue_worker

@app.on_event("startup")
async def _start_background_workers():
    asyncio.create_task(start_queue_worker())'''


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 patch_startup_hook.py <path-to-main.py>")
        sys.exit(1)

    path = sys.argv[1]
    with open(path, "r") as f:
        content = f.read()

    if "_start_background_workers" in content:
        print("Startup hook already present — nothing to do.")
        return

    if ANCHOR not in content:
        print(f"ERROR: could not find anchor '{ANCHOR}'. Paste the current line "
              "and I'll adjust the script.")
        sys.exit(1)

    backup_path = path + ".bak_before_startup_patch"
    with open(backup_path, "w") as f:
        f.write(content)
    print(f"Backup written to {backup_path}")

    new_content = content.replace(ANCHOR, ADDITION, 1)
    with open(path, "w") as f:
        f.write(new_content)

    print(f"Patched {path} successfully — startup hook added.")


if __name__ == "__main__":
    main()
