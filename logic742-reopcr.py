from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import stat
import subprocess
import tempfile
import time
from urllib.parse import urlparse
import zipfile

import requests
import streamlit as st
import streamlit.components.v1 as components

BASE_DIR = Path(__file__).resolve().parent
ICON_PATH = BASE_DIR / "icon.png"

# 1. st.set_page_config MUST run before any other Streamlit command
st.set_page_config(
    page_title="Recon OSINT Tools",
    page_icon=str(ICON_PATH) if ICON_PATH.exists() else "🕵️",
    layout="centered",
)

# 2. Google Analytics 4 Tracking
GA_ID = "G-P8Q74D92Z1"
GA_URL = f"https://www.googletagmanager.com/gtag/js?id={GA_ID}"

ga_code = f"""
<script async src="{GA_URL}"></script>
<script>
  window.dataLayer = window.dataLayer || [];
  function gtag(){{dataLayer.push(arguments);}}
  gtag('js', new Date());
  gtag('config', '{GA_ID}', {{
    'page_location': 'https://osint-website.streamlit.app',
    'page_title': 'Recon OSINT Tools',
    'cookie_flags': 'SameSite=None;Secure'
  }});
</script>
"""
components.html(ga_code, height=0, width=0)

photo_path = BASE_DIR / "photo.jpg"
if photo_path.exists():
    st.image(str(photo_path), caption="Welcome To This Web")

st.title("Recon Tools")

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
MAX_IMAGE_BYTES = 15 * 1024 * 1024  # 15 MB
COOLDOWN_SECONDS = 3.0


def on_cooldown(key: str) -> bool:
    now = time.monotonic()
    last = st.session_state.get(key, 0.0)
    if now - last < COOLDOWN_SECONDS:
        remaining = round(COOLDOWN_SECONDS - (now - last), 1)
        st.warning(f"Wait {remaining}s before running again.")
        return True
    st.session_state[key] = now
    return False


def normalize_domain(raw: str, *, allow_scheme: bool = False) -> str | None:
    value = raw.strip()
    if not value or value.startswith("-") or any(ch.isspace() for ch in value):
        return None
    if "://" in value:
        if not allow_scheme:
            return None
        parsed = urlparse(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return None
        host = parsed.hostname.lower()
        return host if DOMAIN_RE.match(host) else None
    host = value.lower()
    return host if DOMAIN_RE.match(host) else None


def safe_subprocess_output(res: subprocess.CompletedProcess[str]) -> str:
    if res.stdout and res.stdout.strip():
        return res.stdout.strip()
    if res.returncode != 0:
        return "Tool exited with an error. Check server logs for details."
    return "No output returned."


@st.cache_resource
def get_subfinder() -> str:
    bin_path = Path("/tmp/subfinder")
    if bin_path.exists() and os.access(bin_path, os.X_OK):
        return str(bin_path)

    zip_path = BASE_DIR / "subfinder_2.16.0_linux_amd64.zip"
    if not zip_path.exists():
        raise FileNotFoundError(f"{zip_path.name} not found next to script.")

    tmp_file: Path | None = None
    try:
        with zipfile.ZipFile(zip_path, "r") as z:
            member = next(
                (m for m in z.namelist() if not m.endswith("/") and Path(m).name == "subfinder"),
                None,
            )
            if not member:
                raise FileNotFoundError("subfinder binary not found inside archive.")

            with tempfile.NamedTemporaryFile(dir="/tmp", prefix=".subfinder_", delete=False) as tf:
                tmp_file = Path(tf.name)
                with z.open(member) as src:
                    shutil.copyfileobj(src, tf)

        tmp_file.chmod(tmp_file.stat().st_mode | stat.S_IEXEC)
        os.replace(tmp_file, bin_path)
        tmp_file = None
        return str(bin_path)
    finally:
        if tmp_file is not None and tmp_file.exists():
            tmp_file.unlink(missing_ok=True)


# 1. Firewall Detection
st.subheader("Show Firewall")
cmd_1 = st.text_input("Write command there : ", placeholder="example: web.com", key="input_1")

if st.button("Run", key="btn_1") and not on_cooldown("cd_1"):
    target = normalize_domain(cmd_1, allow_scheme=True)
    if not target:
        st.error("Enter a valid domain or http(s) URL without flags, spaces, or shell operators.")
    else:
        wafw00f_bin = shutil.which("wafw00f") or "/home/adminuser/venv/bin/wafw00f"
        try:
            res = subprocess.run(
                [wafw00f_bin, "--no-colors", target],
                capture_output=True,
                text=True,
                timeout=30,
            )
            st.code(safe_subprocess_output(res))
        except FileNotFoundError:
            st.error("wafw00f binary not found in venv or PATH.")
        except subprocess.TimeoutExpired:
            st.error("wafw00f timed out after 30s.")


# 2. Subdomain Enumeration
st.subheader("Get Subdomains From Web")
cmd_2 = st.text_input("Enter domain:", placeholder="example: website.com", key="input_2")

if st.button("Run", key="btn_2") and not on_cooldown("cd_2"):
    target = normalize_domain(cmd_2, allow_scheme=False)
    if not target:
        st.error("Enter a valid domain without flags, spaces, or shell operators.")
    else:
        with st.spinner("Scanning subdomains..."):
            try:
                sf_bin = get_subfinder()
                res = subprocess.run(
                    [sf_bin, "-silent", "-d", target, "-timeout", "10", "-max-time", "1", "-nc"],
                    capture_output=True,
                    text=True,
                    timeout=75,
                )
                st.code(safe_subprocess_output(res))
            except FileNotFoundError as exc:
                st.error(str(exc))
            except subprocess.TimeoutExpired as e:
                partial = (
                    e.stdout.decode("utf-8", errors="ignore")
                    if isinstance(e.stdout, bytes)
                    else (e.stdout or "")
                )
                if partial.strip():
                    st.warning("Scan reached time limit — showing subdomains found so far:")
                    st.code(partial)
                else:
                    st.warning("Scan timed out before finding subdomains. Try a smaller domain.")


# 3. WHOIS Lookup
st.subheader("Get Information of Web")
cmd_3 = st.text_input("Enter domain:", placeholder="example: website.com", key="input_3")

if st.button("Run", key="btn_3") and not on_cooldown("cd_3"):
    target = normalize_domain(cmd_3, allow_scheme=False)
    if not target:
        st.error("Enter a valid domain without flags, spaces, or shell operators.")
    else:
        with st.spinner("Running WHOIS..."):
            try:
                res = subprocess.run(
                    ["whois", target],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                st.code(safe_subprocess_output(res))
            except FileNotFoundError:
                st.error("whois binary not found.")
            except subprocess.TimeoutExpired:
                st.error("WHOIS lookup timed out.")


# 4. EXIF Metadata Viewer
st.subheader("Show EXIF Information From Picture")
cmd_4 = st.file_uploader("Upload an image:", type=["png", "jpg", "jpeg"], key="input_4")

if cmd_4 is not None:
    buf = cmd_4.getbuffer()
    if cmd_4.size > MAX_IMAGE_BYTES or len(buf) > MAX_IMAGE_BYTES:
        st.error("File too large. Maximum allowed size is 15 MB.")
    else:
        ext = Path(cmd_4.name).suffix.lower()
        safe_ext = ext if ext in {".png", ".jpg", ".jpeg"} else ".jpg"
        with tempfile.NamedTemporaryFile(delete=False, suffix=safe_ext) as tmp:
            tmp.write(buf)
            tmp_path = tmp.name
        try:
            res = subprocess.run(
                ["exiftool", tmp_path],
                capture_output=True,
                text=True,
                timeout=15,
            )
            st.code(safe_subprocess_output(res))
        except FileNotFoundError:
            st.error("exiftool binary not found.")
        except subprocess.TimeoutExpired:
            st.error("exiftool timed out.")
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)


# 5. Username Checker
HEADERS = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
TIMEOUT = (4, 8)


def build_sites(username: str) -> dict[str, str]:
    return {
        "TikTok": f"https://www.tiktok.com/@{username}",
        "GitHub": f"https://github.com/{username}",
        "Reddit": f"https://www.reddit.com/user/{username}/about.json",
        "YouTube": f"https://www.youtube.com/@{username}",
        "Pinterest": f"https://www.pinterest.com/{username}/",
        "Vimeo": f"https://vimeo.com/{username}",
        "GitLab": f"https://gitlab.com/{username}",
        "Telegram": f"https://t.me/{username}",
        "Twitch": f"https://www.twitch.tv/{username}",
        "SoundCloud": f"https://soundcloud.com/{username}",
    }


def check_site(site: str, url: str, username: str) -> str:
    last_exc = None
    for attempt in range(2):
        try:
            r = requests.get(url, headers=HEADERS, timeout=TIMEOUT, allow_redirects=True)
            text = r.text

            if site == "TikTok":
                found = '"statusCode":0' in text and r.status_code == 200
            elif site == "GitLab":
                found = r.status_code == 200 and "users/sign_in" not in r.url
            elif site == "Telegram":
                found = r.status_code == 200 and "tgme_page_extra" in text
            elif site == "Twitch":
                return f"[By-Logic742] {site}: {username} UNKNOWN (SPA/check manually)"
            else:
                found = r.status_code == 200

            if found:
                return f"[By-Logic742] {site}: {username} Found -> {url}"
            return f"[By-Logic742] {site}: {username} Not Found ({r.status_code})"
        except requests.exceptions.SSLError:
            return f"[By-Logic742] {site}: {username} Error (SSL/TLS)"
        except requests.exceptions.ProxyError:
            return f"[By-Logic742] {site}: {username} Error (Proxy)"
        except requests.RequestException as exc:
            last_exc = exc
            time.sleep(0.5 * (attempt + 1))

    return f"[By-Logic742] {site}: {username} Error ({type(last_exc).__name__})"


st.subheader("Sherlock Information for Usernames")
cmd_5 = st.text_input("Enter username:", placeholder="example: username", key="input_5")

if st.button("Run", key="btn_5") and not on_cooldown("cd_5"):
    username = cmd_5.strip().lstrip("@")
    if not username or not USERNAME_RE.match(username):
        st.error("Enter a valid username (letters, numbers, _, ., - only).")
    else:
        with st.spinner("Checking usernames..."):
            sites = build_sites(username)
            with ThreadPoolExecutor(max_workers=6) as pool:
                futures = [pool.submit(check_site, site, url, username) for site, url in sites.items()]
                lines = [fut.result() for fut in as_completed(futures)]
            st.code("\n".join(lines))


# 6. Fast Subnet Ping + Reverse DNS
def _resolve_hostname(ip_str: str) -> str:
    try:
        host, _, _ = socket.gethostbyaddr(ip_str)
        return host
    except (socket.herror, socket.gaierror, OSError):
        return "-"


def _tcp_probe(ip_str: str, timeout: float = 0.6) -> bool:
    for port in (80, 443, 53):
        try:
            with socket.create_connection((ip_str, port), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def _ping_and_resolve(ip_str: str, ping_bin: str | None, is_windows: bool) -> tuple[str, str] | None:
    reachable = False
    if ping_bin:
        cmd = (
            [ping_bin, "-n", "1", "-w", "500", ip_str]
            if is_windows
            else [ping_bin, "-c", "1", "-W", "1", ip_str]
        )
        try:
            result = subprocess.run(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            reachable = result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired):
            reachable = False
    else:
        reachable = _tcp_probe(ip_str)

    if not reachable:
        return None
    return ip_str, _resolve_hostname(ip_str)


def cmd_6(raw_ip: str, max_workers: int = 32) -> list[tuple[str, str]]:
    network = ipaddress.ip_network(f"{raw_ip.strip()}/24", strict=False)
    is_windows = platform.system().lower() == "windows"
    ping_bin = shutil.which("ping")
    hosts = [str(ip) for ip in network.hosts()]
    found: list[tuple[str, str]] = []

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(_ping_and_resolve, ip, ping_bin, is_windows) for ip in hosts]
        for future in as_completed(futures):
            entry = future.result()
            if entry:
                found.append(entry)

    found.sort(key=lambda item: ipaddress.ip_address(item[0]))
    return found


st.subheader("Subnet Ping & Reverse DNS")
ip_input_6 = st.text_input("Enter IP (scans /24):", placeholder="example: 192.168.0.1", key="input_6")

if st.button("Run", key="btn_6") and not on_cooldown("cd_6"):
    raw_ip = ip_input_6.strip()
    if not raw_ip:
        st.warning("Enter an IP address first.")
    else:
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError:
            st.error(f"Invalid IP: {raw_ip}")
        else:
            if not ip_obj.is_global:
                st.error("Private, loopback, or internal IP addresses are not allowed.")
            else:
                if not shutil.which("ping"):
                    st.caption("ping not found in environment; using TCP fallback (ports 80/443/53).")
                with st.spinner("Scanning /24 subnet and resolving PTR records..."):
                    found = cmd_6(raw_ip)
                if found:
                    lines = [f"{ip:<16} {hostname}" for ip, hostname in found]
                    st.code("\n".join(lines))
                else:
                    st.info("No responding hosts found.")
