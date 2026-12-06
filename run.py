"""Start Secure Task Manager:  python run.py   (HTTP only: set HTTPS=0)."""
import os
import sys

import integrity
from app import create_app


def main() -> None:
    app = create_app()

    ok, report = integrity.verify()
    if not ok:
        print("WARNING: source files differ from integrity_manifest.json:")
        for kind, names in report.items():
            for name in names:
                print(f"  {kind}: {name}")
        print("If you changed these files on purpose, run: python manage.py integrity-update\n")
        if os.environ.get("STRICT_INTEGRITY") == "1":
            sys.exit("STRICT_INTEGRITY=1: refusing to start.")

    https = bool(app.config["HTTPS"])
    host, port = app.config["HOST"], app.config["PORT"]
    print(f"\n  Secure Task Manager is running at {'https' if https else 'http'}://{host}:{port}")
    if https:
        print("  (self-signed development certificate: your browser will show a warning once;"
              " choose 'Advanced' > 'Proceed'. Or start with HTTPS=0 for plain HTTP.)")
    print("  Press Ctrl+C to stop.\n")
    app.run(host=host, port=port, debug=False, load_dotenv=False, ssl_context="adhoc" if https else None)


if __name__ == "__main__":
    main()
