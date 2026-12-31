"""Run after wasm-bindgen. Serve the generated directory only, on loopback."""
import functools
import http.server
import pathlib
import os
import threading
import sys
import subprocess
from playwright.sync_api import sync_playwright

if len(sys.argv) == 1:
    failed = []
    for name in ("chromium", "firefox", "webkit"):
        try:
            subprocess.run([sys.executable, "-u", __file__, name], timeout=90, check=True)
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError):
            failed.append(name)
    if failed:
        raise SystemExit(f"Failed engines: {failed}")
    raise SystemExit(0)
if sys.argv[1:] not in (["chromium"], ["firefox"], ["webkit"]):
    raise SystemExit("Expected chromium, firefox or webkit")

root = pathlib.Path(__file__).resolve().parent / "target" / "web"
assert (root / "check.js").is_file()
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(root))
with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with sync_playwright() as pw:
            engine = getattr(pw, sys.argv[1])
            opts = {}
            if os.getenv(engine.name.upper() + "_EXECUTABLE"):
                opts["executable_path"] = os.environ[engine.name.upper() + "_EXECUTABLE"]
            elif engine == pw.chromium and os.getenv("CHROMIUM"):
                opts["executable_path"] = os.environ["CHROMIUM"]
            browser = engine.launch(**opts)
            try:
                page = browser.new_page()
                page.goto(f"http://127.0.0.1:{server.server_port}/")
                values = page.evaluate("""async () => {
                    const m = await import('/check.js');
                    await m.default();
                    return [[4,3,false],[5,3,false],[14,3,false],[15,3,false],
                            [7,4,false],[7,3,true]].map(a => m.sample(...a));
                }""")
                if values != [False,True,True,False,False,False]:
                    raise ValueError(values)
                print(engine.name, browser.version, values)
            finally:
                browser.close()
    finally:
        server.shutdown()
