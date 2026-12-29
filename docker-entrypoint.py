"""Container entrypoint: fix DATA_DIR ownership, then drop privileges.

Persistent disks (Render) and fresh named volumes may mount root-owned while
the app must run as the unprivileged ``appuser``. If we start as root we
chown DATA_DIR (top level + existing entries, best effort) and setuid to
appuser before exec'ing the app. If we already start unprivileged we exec
directly. The app itself never runs as root.
"""
import os
import pwd
import sys


# Fixes ownership of the data volume, then drops root privileges before
# starting the app.
def main() -> None:
    data_dir = os.environ.get("DATA_DIR", "/data")
    if os.geteuid() == 0:
        try:
            user = pwd.getpwnam("appuser")
            os.makedirs(data_dir, exist_ok=True)
            for root, dirs, files in os.walk(data_dir):
                try:
                    os.chown(root, user.pw_uid, user.pw_gid)
                except OSError:
                    pass
                for name in files:
                    try:
                        os.chown(os.path.join(root, name), user.pw_uid, user.pw_gid)
                    except OSError:
                        pass
            os.setgroups([])
            os.setgid(user.pw_gid)
            os.setuid(user.pw_uid)
            os.environ["HOME"] = user.pw_dir
        except Exception as exc:  # never block startup on ownership fixing
            print(f"entrypoint: privilege drop skipped: {exc}", file=sys.stderr)
    os.execvp(sys.executable, [sys.executable, "-m", "app.main"])


if __name__ == "__main__":
    main()
