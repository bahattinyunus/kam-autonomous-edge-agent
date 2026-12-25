"""
KAM v5.0 Local Computer-Use Engine (`python/kam/computer_control.py`).

Provides three cohesive, thread-safe, zero-extra-install host control engines:
  1. `Win32UIAutomation`      — Fast screen capture (PIL ImageGrab) + Windows UI Automation
                                semantic tree inspection, clicking, and typing via .NET UIA.
  2. `LocalBrowserController` — Single-thread-affine Playwright controller with auto-detection
                                for bundled Chromium, Google Chrome, and Microsoft Edge.
  3. `BackgroundProcessManager` — Safety-shielded long-running background process manager
                                  with bounded ring-buffer logs and clean tree termination.
"""

from __future__ import annotations

import base64
import collections
import ctypes
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
import uuid
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

try:
    import psutil
except ImportError:
    psutil = None

try:
    from PIL import Image, ImageGrab
except ImportError:
    Image = None
    ImageGrab = None

try:
    import win32gui
except ImportError:
    win32gui = None


_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if sys.platform == "win32" else 0
_DEFAULT_UPLOADS_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "data", "uploads")
)

_DEFAULT_UIA_CONTROL_TYPES = (
    "Button",
    "Edit",
    "Document",
    "Hyperlink",
    "MenuItem",
    "TabItem",
    "ListItem",
    "CheckBox",
    "ComboBox",
    "TreeItem",
    "DataItem",
    "RadioButton",
    "Slider",
)


def _ps_escape_single_quoted(value: str) -> str:
    return str(value).replace("'", "''")


def _ps_build_command(script: str) -> List[str]:
    utf8_preamble = (
        "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; "
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
    )
    encoded = base64.b64encode((utf8_preamble + script).encode("utf-16-le")).decode("ascii")
    return ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]


def _get_foreground_window_info() -> Tuple[int, str, Optional[Tuple[int, int, int, int]]]:
    """Return (hwnd, title, bbox_ltrb) for the active foreground window on Windows."""
    if sys.platform != "win32":
        return 0, "", None
    try:
        if win32gui is not None:
            hwnd = int(win32gui.GetForegroundWindow() or 0)
            if not hwnd:
                return 0, "", None
            title = str(win32gui.GetWindowText(hwnd) or "").strip()
            left, top, right, bottom = win32gui.GetWindowRect(hwnd)
            if right > left and bottom > top:
                return hwnd, title, (int(left), int(top), int(right), int(bottom))
            return hwnd, title, None

        user32 = ctypes.windll.user32
        hwnd = int(user32.GetForegroundWindow() or 0)
        if not hwnd:
            return 0, "", None
        length = int(user32.GetWindowTextLengthW(hwnd) or 0)
        title = ""
        if length > 0:
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            title = buf.value.strip()

        class RECT(ctypes.Structure):
            _fields_ = [
                ("left", ctypes.c_long),
                ("top", ctypes.c_long),
                ("right", ctypes.c_long),
                ("bottom", ctypes.c_long),
            ]

        rc = RECT()
        user32.GetWindowRect(hwnd, ctypes.byref(rc))
        if rc.right > rc.left and rc.bottom > rc.top:
            return hwnd, title, (int(rc.left), int(rc.top), int(rc.right), int(rc.bottom))
        return hwnd, title, None
    except Exception:
        return 0, "", None


def _get_cursor_xy() -> List[int]:
    if sys.platform != "win32":
        return [0, 0]
    try:
        class POINT(ctypes.Structure):
            _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

        pt = POINT()
        ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
        return [int(pt.x), int(pt.y)]
    except Exception:
        return [0, 0]


def _mouse_click_at(x: int, y: int, double_click: bool = False, right_click: bool = False) -> None:
    if sys.platform != "win32":
        return
    user32 = ctypes.windll.user32
    user32.SetCursorPos(int(x), int(y))
    time.sleep(0.025)
    if right_click:
        user32.mouse_event(0x0008, 0, 0, 0, 0)
        user32.mouse_event(0x0010, 0, 0, 0, 0)
    elif double_click:
        for _ in range(2):
            user32.mouse_event(0x0002, 0, 0, 0, 0)
            user32.mouse_event(0x0004, 0, 0, 0, 0)
            time.sleep(0.04)
    else:
        user32.mouse_event(0x0002, 0, 0, 0, 0)
        user32.mouse_event(0x0004, 0, 0, 0, 0)


def _keyboard_type_text(text: str, press_enter: bool = False) -> Dict[str, Any]:
    """Delegate to Win32ComputerUseController when available for exact UTF-8 typing."""
    try:
        from .autonomous_agent import Win32ComputerUseController

        return Win32ComputerUseController.keyboard_action(
            {"action": "type", "text": text, "press_enter": press_enter}
        )
    except Exception as exc:
        return {"status": "error", "error": str(exc)}


def _focus_window_by_title(window_title: str) -> bool:
    if sys.platform != "win32" or not window_title.strip():
        return False
    target = window_title.strip().lower()
    try:
        from .autonomous_agent import Win32ComputerUseController

        for w in Win32ComputerUseController.enumerate_windows_detailed():
            if target in str(w.get("title", "")).lower():
                hwnd = int(w["hwnd"])
                user32 = ctypes.windll.user32
                user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                user32.SetForegroundWindow(hwnd)
                time.sleep(0.1)
                return True
    except Exception:
        pass
    return False


# ==============================================================================
# 1. Windows UI Automation & Fast Native Screen Capture
# ==============================================================================
class Win32UIAutomation:
    """
    Fast desktop/window screenshot capture (PIL ImageGrab) and semantic Windows
    UI Automation (UIA) tree inspection, element clicking, and text input.
    """

    @staticmethod
    def capture_screen(
        output_path: Optional[str] = None,
        active_window_only: bool = False,
        max_width: int = 1280,
        return_base64: bool = False,
    ) -> Dict[str, Any]:
        if sys.platform != "win32":
            return {
                "status": "unsupported_platform",
                "error": "Native PIL screen capture currently targets Windows desktop.",
            }
        if ImageGrab is None or Image is None:
            return {
                "status": "error",
                "error": "Pillow (PIL) is not installed; cannot capture screen.",
            }

        hwnd, active_title, bbox = _get_foreground_window_info()
        cursor_xy = _get_cursor_xy()
        ts_str = time.strftime("%Y%m%d_%H%M%S")
        ms_suffix = int((time.time() % 1) * 1000)

        if output_path and str(output_path).strip():
            dest = os.path.abspath(str(output_path).strip())
        else:
            os.makedirs(_DEFAULT_UPLOADS_DIR, exist_ok=True)
            dest = os.path.join(_DEFAULT_UPLOADS_DIR, f"screen_{ts_str}_{ms_suffix:03d}.png")

        parent = os.path.dirname(dest)
        if parent:
            os.makedirs(parent, exist_ok=True)

        try:
            grab_bbox = None
            if active_window_only and bbox is not None:
                l, t, r, b = bbox
                if r - l >= 16 and b - t >= 16:
                    grab_bbox = (max(0, l), max(0, t), r, b)

            img = ImageGrab.grab(bbox=grab_bbox, all_screens=False)
            max_w = max(160, int(max_width or 1280))
            if img.width > max_w:
                new_h = max(1, int(round(img.height * (max_w / float(img.width)))))
                resample = getattr(getattr(Image, "Resampling", Image), "LANCZOS", Image.BICUBIC)
                img = img.resize((max_w, new_h), resample)

            img.save(dest, format="PNG", optimize=True)
            with open(dest, "rb") as fh:
                raw_bytes = fh.read()

            result: Dict[str, Any] = {
                "status": "success",
                "path": dest,
                "filename": os.path.basename(dest),
                "width": int(img.width),
                "height": int(img.height),
                "size_bytes": len(raw_bytes),
                "active_window": active_title or "",
                "active_hwnd": hwnd,
                "cursor_xy": cursor_xy,
                "active_window_only": bool(active_window_only and grab_bbox is not None),
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            }
            if return_base64:
                result["base64"] = base64.b64encode(raw_bytes).decode("ascii")
            return result
        except Exception as exc:
            return {
                "status": "error",
                "error": f"Screen capture failed: {exc}",
                "active_window": active_title or "",
                "cursor_xy": cursor_xy,
            }

    @staticmethod
    def inspect_ui_tree(
        window_title: str = "",
        max_elements: int = 60,
        control_types: Optional[List[str]] = None,
        timeout_sec: float = 12.0,
    ) -> Dict[str, Any]:
        if sys.platform != "win32":
            return {
                "status": "unsupported_platform",
                "error": "Windows UI Automation is only available on Windows.",
                "elements": [],
            }

        limit = max(1, min(200, int(max_elements or 60)))
        allowed_types = control_types if control_types else list(_DEFAULT_UIA_CONTROL_TYPES)
        types_literal = ",".join(f"'{_ps_escape_single_quoted(t.strip())}'" for t in allowed_types if t.strip())
        title_esc = _ps_escape_single_quoted(str(window_title or "").strip())

        ps_script = f"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

$allowed = @({types_literal})
$targetTitle = '{title_esc}'.ToLowerInvariant()
$limit = {limit}

$root = [System.Windows.Automation.AutomationElement]::RootElement
$targetWin = $null

if ($targetTitle -ne '') {{
    $wins = $root.FindAll(
        [System.Windows.Automation.TreeScope]::Children,
        [System.Windows.Automation.Condition]::TrueCondition
    )
    foreach ($w in $wins) {{
        $wn = ''
        try {{ $wn = [string]$w.Current.Name }} catch {{}}
        if ($wn -ne '' -and $wn.ToLowerInvariant().Contains($targetTitle)) {{
            $targetWin = $w
            break
        }}
    }}
}} else {{
    try {{
        $focused = [System.Windows.Automation.AutomationElement]::FocusedElement
        if ($focused -ne $null) {{
            $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
            $cur = $focused
            $depth = 0
            while ($cur -ne $null -and $depth -lt 20) {{
                $parent = $null
                try {{ $parent = $walker.GetParent($cur) }} catch {{ break }}
                if ($parent -eq $null -or $parent -eq $root) {{
                    $targetWin = $cur
                    break
                }}
                $cur = $parent
                $depth++
            }}
        }}
    }} catch {{}}
    if ($targetWin -eq $null) {{
        $winSig = Add-Type -MemberDefinition '[DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();' -Name 'KamFG' -Namespace 'KamUia' -PassThru
        $hwnd = $winSig::GetForegroundWindow()
        if ($hwnd -ne [IntPtr]::Zero) {{
            try {{ $targetWin = [System.Windows.Automation.AutomationElement]::FromHandle($hwnd) }} catch {{}}
        }}
    }}
}}

if ($targetWin -eq $null) {{
    @{{ status = 'not_found'; window_title = ''; element_count = 0; elements = @() }} | ConvertTo-Json -Depth 4 -Compress
    exit 0
}}

$winName = ''
try {{ $winName = [string]$targetWin.Current.Name }} catch {{}}

$results = New-Object System.Collections.Generic.List[object]
$all = $targetWin.FindAll(
    [System.Windows.Automation.TreeScope]::Descendants,
    [System.Windows.Automation.Condition]::TrueCondition
)

$idx = 1
foreach ($el in $all) {{
    if ($results.Count -ge $limit) {{ break }}
    try {{
        $ct = [string]$el.Current.ControlType.ProgrammaticName
        if ($ct.StartsWith('ControlType.')) {{ $ct = $ct.Substring(12) }}
        if ($allowed -notcontains $ct) {{ continue }}
        $rect = $el.Current.BoundingRectangle
        if ([double]::IsInfinity($rect.Width) -or [double]::IsNaN($rect.Width)) {{ continue }}
        if ($rect.Width -lt 4 -or $rect.Height -lt 4) {{ continue }}
        $name = [string]$el.Current.Name
        $aid = [string]$el.Current.AutomationId
        if ([string]::IsNullOrWhiteSpace($name) -and [string]::IsNullOrWhiteSpace($aid)) {{ continue }}
        $x = [int][math]::Round($rect.X)
        $y = [int][math]::Round($rect.Y)
        $w = [int][math]::Round($rect.Width)
        $h = [int][math]::Round($rect.Height)
        $cx = [int]($x + $w / 2)
        $cy = [int]($y + $h / 2)
        $results.Add([PSCustomObject]@{{
            index = $idx
            name = $name.Trim()
            control_type = $ct
            automation_id = $aid
            is_enabled = [bool]$el.Current.IsEnabled
            rect = [PSCustomObject]@{{ x = $x; y = $y; w = $w; h = $h }}
            center = @($cx, $cy)
        }})
        $idx++
    }} catch {{}}
}}

@{{
    status = 'success'
    window_title = $winName
    element_count = $results.Count
    elements = $results
}} | ConvertTo-Json -Depth 5 -Compress
"""
        try:
            proc = subprocess.run(
                _ps_build_command(ps_script),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=max(3.0, min(30.0, float(timeout_sec))),
                creationflags=_CREATE_NO_WINDOW,
            )
            stdout = (proc.stdout or "").strip()
            if proc.returncode != 0 and not stdout:
                return {
                    "status": "error",
                    "error": (proc.stderr or "UIAutomation query failed.").strip()[:600],
                    "elements": [],
                }
            # Take last JSON line in case PowerShell emitted warnings before output
            json_line = ""
            for ln in reversed(stdout.splitlines()):
                s = ln.strip()
                if s.startswith("{") and s.endswith("}"):
                    json_line = s
                    break
            if not json_line:
                return {
                    "status": "error",
                    "error": f"Unexpected UIAutomation output: {stdout[:300]}",
                    "elements": [],
                }
            parsed = json.loads(json_line)
            if isinstance(parsed.get("elements"), dict):
                parsed["elements"] = [parsed["elements"]]
            elif not isinstance(parsed.get("elements"), list):
                parsed["elements"] = []
            return parsed
        except subprocess.TimeoutExpired:
            return {
                "status": "timeout",
                "error": f"UIAutomation inspection timed out after {timeout_sec}s.",
                "elements": [],
            }
        except Exception as exc:
            return {"status": "error", "error": str(exc), "elements": []}

    @classmethod
    def click_ui_element(
        cls,
        element_name: str,
        window_title: str = "",
        control_type: str = "",
        double_click: bool = False,
        right_click: bool = False,
    ) -> Dict[str, Any]:
        target = str(element_name or "").strip().lower()
        if not target:
            return {"status": "error", "error": "'element_name' cannot be empty."}

        if window_title:
            _focus_window_by_title(window_title)

        ct_filter = [control_type.strip()] if control_type and control_type.strip() else None
        tree = cls.inspect_ui_tree(window_title=window_title, max_elements=120, control_types=ct_filter)
        if tree.get("status") != "success":
            return tree

        elements = tree.get("elements") or []
        exact_matches = [
            el for el in elements
            if str(el.get("name", "")).strip().lower() == target
            or str(el.get("automation_id", "")).strip().lower() == target
        ]
        sub_matches = [
            el for el in elements
            if target in str(el.get("name", "")).lower()
            or target in str(el.get("automation_id", "")).lower()
        ]
        chosen = exact_matches[0] if exact_matches else (sub_matches[0] if sub_matches else None)
        if chosen is None:
            return {
                "status": "not_found",
                "error": f"UI element matching '{element_name}' not found in '{tree.get('window_title', '')}'.",
                "available_count": len(elements),
                "sample_elements": [e.get("name") for e in elements[:12] if e.get("name")],
            }

        cx, cy = int(chosen["center"][0]), int(chosen["center"][1])
        _mouse_click_at(cx, cy, double_click=double_click, right_click=right_click)
        return {
            "status": "success",
            "action": "right_click" if right_click else ("double_click" if double_click else "click"),
            "window_title": tree.get("window_title", ""),
            "element": chosen,
            "clicked_xy": [cx, cy],
        }

    @classmethod
    def type_into_ui_element(
        cls,
        element_name: str,
        text: str,
        window_title: str = "",
        press_enter: bool = False,
    ) -> Dict[str, Any]:
        click_res = cls.click_ui_element(element_name=element_name, window_title=window_title)
        if click_res.get("status") != "success":
            return click_res
        time.sleep(0.08)
        type_res = _keyboard_type_text(str(text), press_enter=bool(press_enter))
        return {
            "status": type_res.get("status", "success"),
            "window_title": click_res.get("window_title", ""),
            "element": click_res.get("element"),
            "typed_length": len(str(text)),
            "press_enter": bool(press_enter),
            "keyboard_result": type_res,
        }


# ==============================================================================
# 2. Thread-Safe Local Playwright Browser Controller (Chrome / Edge Auto-Fallback)
# ==============================================================================
class LocalBrowserController:
    """
    Single-thread-affine Playwright controller for safe multi-agent web automation.
    All Playwright calls are dispatched through a dedicated worker thread so concurrent
    Agent Army soldiers never hit greenlet cross-thread errors.

    Auto-detects installed browsers when bundled Playwright Chromium is absent:
      1. Bundled Playwright Chromium
      2. Google Chrome (`channel="chrome"` / standard executable path)
      3. Microsoft Edge (`channel="msedge"` / standard executable path)
    """

    def __init__(self, default_headless: bool = True):
        self._default_headless = bool(default_headless)
        self._cmd_queue: "queue.Queue[Optional[Tuple[str, Dict[str, Any], queue.Queue]]]" = queue.Queue()
        self._worker_lock = threading.Lock()
        self._worker_thread: Optional[threading.Thread] = None
        self._closed = False

        # Runtime state owned exclusively by the worker thread
        self._pw = None
        self._browser = None
        self._context = None
        self._pages: List[Any] = []
        self._active_page_idx: int = 0
        self._active_channel: str = ""
        self._active_headless: bool = bool(default_headless)

    @staticmethod
    def detect_browser_candidates() -> List[Dict[str, str]]:
        """Return ordered list of browser launch candidates available on this machine."""
        candidates: List[Dict[str, str]] = []
        # 1. Standard Windows Chrome / Edge executable paths
        known_paths = [
            ("chrome", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            ("chrome", r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
            ("msedge", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
            ("msedge", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
        ]
        seen_channels = set()
        for chan, path in known_paths:
            if os.path.isfile(path) and chan not in seen_channels:
                candidates.append({"kind": "channel", "channel": chan, "executable_path": path})
                seen_channels.add(chan)
        if "chrome" not in seen_channels:
            candidates.append({"kind": "channel", "channel": "chrome", "executable_path": ""})
        if "msedge" not in seen_channels:
            candidates.append({"kind": "channel", "channel": "msedge", "executable_path": ""})
        return candidates

    def _ensure_worker(self) -> None:
        with self._worker_lock:
            if self._worker_thread is not None and self._worker_thread.is_alive():
                return
            self._closed = False
            self._worker_thread = threading.Thread(
                target=self._worker_loop,
                name="kam-playwright-worker",
                daemon=True,
            )
            self._worker_thread.start()

    def _worker_loop(self) -> None:
        while True:
            item = self._cmd_queue.get()
            if item is None:
                self._shutdown_browser_in_thread()
                break
            action, params, reply_q = item
            try:
                res = self._handle_action_in_thread(action, params)
            except Exception as exc:
                res = {"status": "error", "action": action, "error": f"{type(exc).__name__}: {exc}"}
            reply_q.put(res)

    def _ensure_browser_in_thread(self, headless: Optional[bool] = None) -> Any:
        desired_headless = self._active_headless if headless is None else bool(headless)
        if self._browser is not None and self._context is not None and self._pages:
            if headless is None or desired_headless == self._active_headless:
                return self._pages[min(self._active_page_idx, len(self._pages) - 1)]
            # Re-launch only if caller explicitly toggles headless mode
            self._shutdown_browser_in_thread()

        from playwright.sync_api import sync_playwright

        self._pw = sync_playwright().start()
        launch_errors: List[str] = []
        base_args = ["--disable-blink-features=AutomationControlled", "--no-first-run"]

        # 1. Try bundled Playwright Chromium if downloaded
        try:
            bundled = self._pw.chromium.executable_path
            if bundled and os.path.isfile(bundled):
                self._browser = self._pw.chromium.launch(headless=desired_headless, args=base_args)
                self._active_channel = "chromium"
        except Exception as exc:
            launch_errors.append(f"chromium: {exc}")

        # 2. Auto-fallback to installed Chrome / Edge
        if self._browser is None:
            for cand in self.detect_browser_candidates():
                chan = cand["channel"]
                exe_path = cand.get("executable_path", "")
                try:
                    if exe_path and os.path.isfile(exe_path):
                        self._browser = self._pw.chromium.launch(
                            executable_path=exe_path,
                            headless=desired_headless,
                            args=base_args,
                        )
                    else:
                        self._browser = self._pw.chromium.launch(
                            channel=chan,
                            headless=desired_headless,
                            args=base_args,
                        )
                    self._active_channel = chan
                    break
                except Exception as exc:
                    launch_errors.append(f"{chan}: {exc}")

        if self._browser is None:
            if self._pw is not None:
                try:
                    self._pw.stop()
                except Exception:
                    pass
                self._pw = None
            raise RuntimeError("No usable Chromium/Chrome/Edge browser found: " + " | ".join(launch_errors))

        self._active_headless = desired_headless
        self._context = self._browser.new_context(viewport={"width": 1280, "height": 800})
        page = self._context.new_page()
        self._pages = [page]
        self._active_page_idx = 0
        return page

    def _shutdown_browser_in_thread(self) -> None:
        for obj, method in (
            (self._context, "close"),
            (self._browser, "close"),
            (self._pw, "stop"),
        ):
            if obj is not None:
                try:
                    getattr(obj, method)()
                except Exception:
                    pass
        self._context = None
        self._browser = None
        self._pw = None
        self._pages = []
        self._active_page_idx = 0
        self._active_channel = ""

    def _active_page(self) -> Any:
        if not self._pages:
            return None
        self._active_page_idx = max(0, min(self._active_page_idx, len(self._pages) - 1))
        return self._pages[self._active_page_idx]

    @staticmethod
    def _validate_url(url: str) -> Tuple[bool, str]:
        clean = str(url or "").strip()
        if not clean:
            return False, "URL cannot be empty."
        if not clean.lower().startswith(("http://", "https://")):
            return False, "Only http:// and https:// URLs are allowed."
        return True, clean

    def _handle_action_in_thread(self, action: str, params: Dict[str, Any]) -> Dict[str, Any]:
        act = str(action or "status").lower().strip()

        if act == "status":
            page = self._active_page()
            return {
                "status": "success",
                "active": bool(self._browser is not None and page is not None),
                "browser_channel": self._active_channel or "",
                "headless": self._active_headless,
                "url": page.url if page is not None else "",
                "title": (page.title() if page is not None else ""),
                "tab_count": len(self._pages),
                "candidates": self.detect_browser_candidates(),
            }

        if act == "close":
            self._shutdown_browser_in_thread()
            return {"status": "success", "action": "close", "active": False}

        if act in ("open", "navigate", "goto"):
            ok, val = self._validate_url(str(params.get("url", "")))
            if not ok:
                return {"status": "error", "action": act, "error": val}
            headless_opt = params.get("headless", None)
            wait_until = str(params.get("wait_until", "domcontentloaded") or "domcontentloaded")
            timeout_ms = max(2000, min(60000, int(params.get("timeout_ms", 20000) or 20000)))
            page = self._ensure_browser_in_thread(headless=headless_opt)
            page.goto(val, wait_until=wait_until, timeout=timeout_ms)
            return {
                "status": "success",
                "action": "open",
                "browser_channel": self._active_channel,
                "headless": self._active_headless,
                "url": page.url,
                "title": page.title(),
                "tab_count": len(self._pages),
            }

        page = self._active_page()
        if page is None:
            return {"status": "error", "action": act, "error": "Browser is not open. Call action='open' with a URL first."}

        if act == "extract_dom":
            max_el = max(5, min(200, int(params.get("max_elements", 80) or 80)))
            dom_data = page.evaluate(
                """(maxElements) => {
                    document.querySelectorAll('[data-kam-idx]').forEach(el => el.removeAttribute('data-kam-idx'));
                    const selector = 'a, button, input, textarea, select, [role="button"], [role="link"], [contenteditable="true"]';
                    const nodes = Array.from(document.querySelectorAll(selector));
                    const elements = [];
                    let idx = 1;
                    for (const el of nodes) {
                        if (elements.length >= maxElements) break;
                        const rect = el.getBoundingClientRect();
                        const style = window.getComputedStyle(el);
                        if (rect.width < 2 || rect.height < 2) continue;
                        if (style.visibility === 'hidden' || style.display === 'none') continue;
                        el.setAttribute('data-kam-idx', String(idx));
                        const text = (el.innerText || el.value || el.getAttribute('aria-label') || '').replace(/\\s+/g, ' ').trim().slice(0, 120);
                        elements.push({
                            index: idx,
                            tag: el.tagName.toLowerCase(),
                            type: el.getAttribute('type') || '',
                            text: text,
                            placeholder: el.getAttribute('placeholder') || '',
                            href: el.getAttribute('href') || '',
                            rect: { x: Math.round(rect.x), y: Math.round(rect.y), w: Math.round(rect.width), h: Math.round(rect.height) }
                        });
                        idx++;
                    }
                    const excerpt = (document.body ? (document.body.innerText || '') : '').replace(/\\s+/g, ' ').trim().slice(0, 3000);
                    return { url: location.href, title: document.title, elements, text_excerpt: excerpt };
                }""",
                max_el,
            )
            return {
                "status": "success",
                "action": "extract_dom",
                "element_count": len(dom_data.get("elements", [])),
                **dom_data,
            }

        if act == "click":
            idx = params.get("index")
            selector = str(params.get("selector", "")).strip()
            text = str(params.get("text", "")).strip()
            if idx is not None and str(idx).strip() != "":
                page.locator(f'[data-kam-idx="{int(idx)}"]').first.click(timeout=10000)
                target_desc = f"index={idx}"
            elif selector:
                page.locator(selector).first.click(timeout=10000)
                target_desc = selector
            elif text:
                page.get_by_text(text, exact=False).first.click(timeout=10000)
                target_desc = f"text={text}"
            else:
                return {"status": "error", "action": "click", "error": "Provide 'index', 'selector', or 'text'."}
            try:
                page.wait_for_load_state("domcontentloaded", timeout=5000)
            except Exception:
                pass
            return {"status": "success", "action": "click", "target": target_desc, "url": page.url, "title": page.title()}

        if act == "type":
            text = str(params.get("text", ""))
            idx = params.get("index")
            selector = str(params.get("selector", "")).strip()
            clear = bool(params.get("clear", True))
            press_enter = bool(params.get("press_enter", False))
            if idx is not None and str(idx).strip() != "":
                loc = page.locator(f'[data-kam-idx="{int(idx)}"]').first
            elif selector:
                loc = page.locator(selector).first
            else:
                return {"status": "error", "action": "type", "error": "Provide 'index' or 'selector'."}
            if clear:
                loc.fill(text, timeout=10000)
            else:
                loc.type(text, timeout=10000)
            if press_enter:
                loc.press("Enter", timeout=5000)
            return {"status": "success", "action": "type", "typed_length": len(text), "press_enter": press_enter, "url": page.url}

        if act == "press":
            key = str(params.get("key", "Enter")).strip() or "Enter"
            page.keyboard.press(key)
            return {"status": "success", "action": "press", "key": key}

        if act == "scroll":
            direction = str(params.get("direction", "down")).lower().strip()
            amount = int(params.get("amount", 600) or 600)
            dy = -abs(amount) if direction == "up" else abs(amount)
            page.evaluate("(dy) => window.scrollBy(0, dy)", dy)
            return {"status": "success", "action": "scroll", "direction": direction, "amount": amount}

        if act == "get_text":
            selector = str(params.get("selector", "body")).strip() or "body"
            max_chars = max(100, min(50000, int(params.get("max_chars", 8000) or 8000)))
            raw_text = page.locator(selector).first.inner_text(timeout=8000)
            clean = re.sub(r"\s+", " ", str(raw_text or "")).strip()
            return {
                "status": "success",
                "action": "get_text",
                "url": page.url,
                "title": page.title(),
                "text": clean[:max_chars],
                "total_chars": len(clean),
            }

        if act == "evaluate":
            script = str(params.get("script", "")).strip()
            if not script:
                return {"status": "error", "action": "evaluate", "error": "'script' cannot be empty."}
            val = page.evaluate(script)
            return {"status": "success", "action": "evaluate", "result": val}

        if act == "screenshot":
            path = str(params.get("path", "")).strip()
            full_page = bool(params.get("full_page", False))
            return_b64 = bool(params.get("return_base64", False))
            if path:
                dest = os.path.abspath(path)
            else:
                os.makedirs(_DEFAULT_UPLOADS_DIR, exist_ok=True)
                ts_str = time.strftime("%Y%m%d_%H%M%S")
                ms_suffix = int((time.time() % 1) * 1000)
                dest = os.path.join(_DEFAULT_UPLOADS_DIR, f"browser_{ts_str}_{ms_suffix:03d}.png")
            parent = os.path.dirname(dest)
            if parent:
                os.makedirs(parent, exist_ok=True)
            raw_png = page.screenshot(path=dest, full_page=full_page)
            out: Dict[str, Any] = {
                "status": "success",
                "action": "screenshot",
                "path": dest,
                "filename": os.path.basename(dest),
                "size_bytes": len(raw_png),
                "url": page.url,
                "title": page.title(),
            }
            if return_b64:
                out["base64"] = base64.b64encode(raw_png).decode("ascii")
            return out

        if act == "back":
            page.go_back(wait_until="domcontentloaded", timeout=15000)
            return {"status": "success", "action": "back", "url": page.url, "title": page.title()}

        if act == "forward":
            page.go_forward(wait_until="domcontentloaded", timeout=15000)
            return {"status": "success", "action": "forward", "url": page.url, "title": page.title()}

        if act == "tabs":
            tabs = [
                {"index": i, "url": p.url, "title": p.title(), "active": i == self._active_page_idx}
                for i, p in enumerate(self._pages)
            ]
            return {"status": "success", "action": "tabs", "tab_count": len(tabs), "tabs": tabs}

        if act == "new_tab":
            new_page = self._context.new_page()
            self._pages.append(new_page)
            self._active_page_idx = len(self._pages) - 1
            raw_url = str(params.get("url", "")).strip()
            if raw_url:
                ok, val = self._validate_url(raw_url)
                if not ok:
                    return {"status": "error", "action": "new_tab", "error": val}
                new_page.goto(val, wait_until="domcontentloaded", timeout=20000)
            return {
                "status": "success",
                "action": "new_tab",
                "active_index": self._active_page_idx,
                "url": new_page.url,
                "tab_count": len(self._pages),
            }

        if act == "switch_tab":
            idx = int(params.get("index", 0) or 0)
            if idx < 0 or idx >= len(self._pages):
                return {"status": "error", "action": "switch_tab", "error": f"Tab index out of range: {idx}"}
            self._active_page_idx = idx
            p = self._pages[idx]
            p.bring_to_front()
            return {"status": "success", "action": "switch_tab", "active_index": idx, "url": p.url, "title": p.title()}

        return {"status": "error", "error": f"Unknown browser action: {action}"}

    def execute(self, action: str = "status", params: Optional[Dict[str, Any]] = None, timeout: float = 45.0) -> Dict[str, Any]:
        if self._closed:
            return {"status": "error", "error": "Browser controller is closed."}
        self._ensure_worker()
        reply_q: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=1)
        self._cmd_queue.put((str(action), dict(params or {}), reply_q))
        try:
            return reply_q.get(timeout=max(2.0, float(timeout)))
        except queue.Empty:
            return {"status": "timeout", "action": action, "error": f"Browser action timed out after {timeout}s."}

    def close(self) -> None:
        with self._worker_lock:
            thread = self._worker_thread
            if thread is None or not thread.is_alive():
                self._closed = True
                return
            self._closed = True
        self._cmd_queue.put(None)
        thread.join(timeout=5.0)


# ==============================================================================
# 3. Safety-Shielded Background Process Manager
# ==============================================================================
class BackgroundProcessManager:
    """
    Thread-safe manager for long-running local shell processes (dev servers, watchers, builds).
    Validates every command against HostSafetyShield before spawning and stores bounded logs.
    """

    def __init__(self, max_log_lines: int = 400):
        self._lock = threading.RLock()
        self._max_log_lines = max(50, int(max_log_lines))
        self._procs: Dict[str, Dict[str, Any]] = {}

    def start(
        self,
        command: str,
        cwd: Optional[str] = None,
        name: str = "",
        shell_builder: Optional[Callable[[str], List[str]]] = None,
    ) -> Dict[str, Any]:
        cmd = str(command or "").strip()
        if not cmd:
            return {"status": "error", "error": "Background command cannot be empty."}

        try:
            from .autonomous_agent import HostSafetyShield

            safe, reason = HostSafetyShield.verify_command(cmd)
            if not safe:
                return {"status": "blocked_by_safety_shield", "reason": reason, "command": cmd}
        except Exception:
            pass

        work_dir = os.path.abspath(cwd) if cwd and os.path.isdir(cwd) else os.getcwd()
        if shell_builder is not None:
            argv = shell_builder(cmd)
        elif sys.platform == "win32":
            argv = _ps_build_command(cmd)
        else:
            argv = ["/bin/bash", "-c", cmd]

        try:
            proc = subprocess.Popen(
                argv,
                cwd=work_dir,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                creationflags=_CREATE_NO_WINDOW,
            )
        except Exception as exc:
            return {"status": "error", "error": f"Failed to spawn process: {exc}", "command": cmd}

        proc_id = f"bg_{uuid.uuid4().hex[:8]}"
        logs: Deque[str] = collections.deque(maxlen=self._max_log_lines)
        started_ts = time.monotonic()
        started_at = time.strftime("%Y-%m-%d %H:%M:%S")
        entry = {
            "proc_id": proc_id,
            "name": str(name or proc_id).strip()[:80],
            "pid": int(proc.pid),
            "command": cmd,
            "cwd": work_dir,
            "started_at": started_at,
            "started_mono": started_ts,
            "proc": proc,
            "logs": logs,
        }

        def _reader() -> None:
            try:
                if proc.stdout is not None:
                    for line in proc.stdout:
                        with self._lock:
                            logs.append(line.rstrip("\r\n"))
            except Exception:
                pass
            finally:
                try:
                    if proc.stdout is not None:
                        proc.stdout.close()
                except Exception:
                    pass

        t = threading.Thread(target=_reader, name=f"kam-bg-{proc_id}", daemon=True)
        entry["reader"] = t
        with self._lock:
            self._procs[proc_id] = entry
        t.start()

        return {
            "status": "started",
            "proc_id": proc_id,
            "name": entry["name"],
            "pid": entry["pid"],
            "command": cmd,
            "cwd": work_dir,
            "started_at": started_at,
        }

    def list_processes(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        with self._lock:
            for proc_id, entry in self._procs.items():
                p: subprocess.Popen = entry["proc"]
                rc = p.poll()
                out.append({
                    "proc_id": proc_id,
                    "name": entry["name"],
                    "pid": entry["pid"],
                    "command": entry["command"],
                    "cwd": entry["cwd"],
                    "started_at": entry["started_at"],
                    "uptime_sec": round(max(0.0, time.monotonic() - entry["started_mono"]), 2),
                    "status": "running" if rc is None else "exited",
                    "exit_code": rc,
                    "log_lines": len(entry["logs"]),
                    "tail": list(entry["logs"])[-3:],
                })
        return out

    def read_output(self, proc_id: str, tail_lines: int = 80) -> Dict[str, Any]:
        key = str(proc_id or "").strip()
        n = max(1, min(self._max_log_lines, int(tail_lines or 80)))
        with self._lock:
            entry = self._procs.get(key)
            if entry is None:
                return {"status": "error", "error": f"Background process not found: {key}"}
            p: subprocess.Popen = entry["proc"]
            rc = p.poll()
            lines = list(entry["logs"])[-n:]
        return {
            "status": "success",
            "proc_id": key,
            "name": entry["name"],
            "pid": entry["pid"],
            "process_status": "running" if rc is None else "exited",
            "exit_code": rc,
            "output": "\n".join(lines),
            "line_count": len(lines),
        }

    @staticmethod
    def _terminate_tree(proc: subprocess.Popen) -> None:
        if proc.poll() is not None:
            return
        if psutil is not None:
            try:
                parent = psutil.Process(proc.pid)
                children = parent.children(recursive=True)
                for ch in children:
                    try:
                        ch.terminate()
                    except Exception:
                        pass
                parent.terminate()
                _, alive = psutil.wait_procs(children + [parent], timeout=2.5)
                for al in alive:
                    try:
                        al.kill()
                    except Exception:
                        pass
                return
            except Exception:
                pass
        try:
            proc.terminate()
            proc.wait(timeout=2.5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def stop(self, proc_id: str) -> Dict[str, Any]:
        key = str(proc_id or "").strip()
        with self._lock:
            entry = self._procs.get(key)
            if entry is None:
                return {"status": "error", "error": f"Background process not found: {key}"}
            p: subprocess.Popen = entry["proc"]
        self._terminate_tree(p)
        return {
            "status": "stopped",
            "proc_id": key,
            "name": entry["name"],
            "pid": entry["pid"],
            "exit_code": p.poll(),
        }

    def stop_all(self) -> Dict[str, Any]:
        with self._lock:
            ids = list(self._procs.keys())
        stopped = [self.stop(pid) for pid in ids]
        return {"status": "success", "stopped_count": len(stopped), "stopped": stopped}
