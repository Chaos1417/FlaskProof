from __future__ import annotations

import shutil
import tempfile
import threading
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import cast

from werkzeug.debug import DebuggedApplication
from werkzeug.serving import BaseWSGIServer, make_server

from flaskproof.contracts.defense import VirtualPatchRuleSet
from flaskproof.contracts.protocols import RunningTarget
from flaskproof.contracts.scope import Origin
from flaskproof.contracts.serde import dumps_pretty
from flaskproof.defense.middleware import VirtualPatchMiddleware
from lab.app_factory import create_app
from lab.config import load_settings
from lab.controls import Controls
from lab.db import LabState
from lab.profile_builder import build_profile, write_auth_file
from lab.sessions import SessionStore


class LabTarget:
    def __init__(
        self,
        origin: Origin,
        profile_path: str,
        auth_file: str,
        server: BaseWSGIServer,
        thread: threading.Thread,
        temp_dir: str,
        state: LabState,
        store: SessionStore,
    ) -> None:
        self.origin = origin
        self.profile_path = profile_path
        self.auth_file = auth_file
        self._server = server
        self._thread = thread
        self._temp_dir = temp_dir
        self._state = state
        self._store = store
        self._stopped = False

    def reset(self) -> None:
        self._state.reset()
        self._store.clear()

    def stop(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)
        shutil.rmtree(self._temp_dir, ignore_errors=True)


class LabLauncher:
    def start(
        self,
        *,
        profile_name: str,
        rules: VirtualPatchRuleSet | None,
        port: int = 0,
    ) -> RunningTarget:
        if profile_name not in ("vulnerable", "hardened"):
            raise ValueError("unknown lab profile")
        controls = Controls.vulnerable() if profile_name == "vulnerable" else Controls.hardened()
        settings = load_settings()
        state = LabState(settings)
        store = SessionStore()
        app = create_app(controls, state, store, settings)
        wrapped_app: Callable[..., Iterable[bytes]] = cast(Callable[..., Iterable[bytes]], app)
        if profile_name == "vulnerable":
            wrapped_app = cast(
                Callable[..., Iterable[bytes]],
                DebuggedApplication(app, evalex=True, console_path="/console"),
            )
        if rules is not None:
            wrapped_app = cast(
                Callable[..., Iterable[bytes]],
                VirtualPatchMiddleware(wrapped_app, rules),
            )
        server = make_server("127.0.0.1", port, wrapped_app, threaded=True)
        thread = threading.Thread(target=server.serve_forever, name="flaskproof-lab", daemon=True)
        thread.start()
        temp_dir = tempfile.mkdtemp(prefix="flaskproof-lab-")
        temp_path = Path(temp_dir)
        profile_path = temp_path / "profile.json"
        auth_path = temp_path / "auth.json"
        profile = build_profile(settings, state)
        profile_path.write_text(dumps_pretty(profile), encoding="utf-8", newline="\n")
        write_auth_file(auth_path, settings)
        port = int(server.socket.getsockname()[1])
        return LabTarget(
            origin=Origin(scheme="http", host="127.0.0.1", port=port),
            profile_path=str(profile_path),
            auth_file=str(auth_path),
            server=server,
            thread=thread,
            temp_dir=temp_dir,
            state=state,
            store=store,
        )
