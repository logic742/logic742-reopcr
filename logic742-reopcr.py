from concurrent.futures import ThreadPoolExecutor, as_completed
import os
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
import requests
import streamlit as st
import re
import shutil
import ipaddress
import platform
import socket
import subprocess
from pathlib import Path
import streamlit as st

ICON_PATH = Path(__file__).resolve().parent / "icon.png"

st.set_page_config(
    page_title="Recon OSINT Tools",
    page_icon=str(ICON_PATH) if ICON_PATH.exists() else "🕵️",
    layout="centered",
)

if os.path.exists("photo.jpg"):
    st.image("photo.jpg", caption="Welcome To This Web")

st.title("Recon Tools")

@st.cache_resource
def get_subfinder():
    bin_path = "/tmp/subfinder"
    if not os.path.exists(bin_path):
        with zipfile.ZipFile("subfinder_2.16.0_linux_amd64.zip", "r") as z:
            z.extract("subfinder", "/tmp")
        os.chmod(bin_path, os.stat(bin_path).st_mode | stat.S_IEXEC)
    return bin_path

st.write("Show Firewall")
cmd_1 = st.text_input("Write command there : ", placeholder="example: web.com", key="input_1")

if st.button("Run", key="btn_1"):
    target = cmd_1.strip()
    if not re.fullmatch(r"[A-Za-z0-9.-]+(?:/[^\s]*)?", target):
        st.error("Enter a domain or URL without shell operators.")
    else:
        wafw00f_bin = shutil.which("wafw00f") or "/home/adminuser/venv/bin/wafw00f"
        try:
            res = subprocess.run(
                [wafw00f_bin, "--no-colors", target],
                capture_output=True,
                text=True,
                timeout=30,
            )
            output = (res.stdout or res.stderr or "No output returned.").strip()
            st.code(output)
        except FileNotFoundError:
            st.error("wafw00f binary not found in venv or PATH.")
        except subprocess.TimeoutExpired:
            st.error("wafw00f timed out after 30s.")
            

st.subheader("Get Subdomains From Web")
cmd_2 = st.text_input("Enter domain:", placeholder="example: website.com", key="input_2")
if st.button("Run", key="btn_2"):
    target = cmd_2.strip()
    if target:
        with st.spinner("Scanning subdomains..."):
            sf_bin = get_subfinder()
            try:
                res = subprocess.run(
                    [sf_bin, "-silent", "-d", target, "-timeout", "10", "-max-time", "1", "-nc"],
                    capture_output=True,
                    text=True,
                    timeout=75,
                )
                st.code(res.stdout or res.stderr or "No subdomains found.")
            except subprocess.TimeoutExpired as e:
                partial = e.stdout.decode("utf-8", errors="ignore") if isinstance(e.stdout, bytes) else (e.stdout or "")
                if partial.strip():
                    st.warning("Scan reached time limit — showing subdomains found so far:")
                    st.code(partial)
                else:
                    st.warning("Scan timed out before finding subdomains. Try a smaller domain.")

# 3. WHOIS Lookup
st.subheader("Get Information of Web")
cmd_3 = st.text_input("Enter domain:", placeholder="example: website.com", key="input_3")
if st.button("Run", key="btn_3"):
    target = cmd_3.strip()
    if target:
        with st.spinner("Running WHOIS..."):
            res = subprocess.run(
                ["whois", target],
                capture_output=True,
                text=True,
                timeout=20,
            )
            st.code(res.stdout or res.stderr)

# 4. EXIF Metadata Viewer
st.subheader("Show EXIF Information From Picture")
cmd_4 = st.file_uploader("Upload an image:", type=["png", "jpg", "jpeg"], key="input_4")
if cmd_4 is not None:
    suffix = os.path.splitext(cmd_4.name)[1]
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp.write(cmd_4.getbuffer())
        tmp_path = tmp.name
    try:
        res = subprocess.run(
            ["exiftool", tmp_path],
            capture_output=True,
            text=True,
            timeout=15,
        )
        st.code(res.stdout or res.stderr)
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

if st.button("Run", key="btn_5"):
    username = cmd_5.strip().lstrip("@")
    if not username:
        st.warning("Enter a username first.")
    else:
        with st.spinner("Checking usernames..."):
            sites = build_sites(username)
            with ThreadPoolExecutor(max_workers=6) as pool:
                futures = [pool.submit(check_site, site, url, username) for site, url in sites.items()]
                lines = [fut.result() for fut in as_completed(futures)]
            st.code("\n".join(lines)
st.subheader("Scan Network")
cmd_6 = st.text_input("Enter IP:", placeholder="example: 8.8.8.8", key="input_6")
if st.button("Run", key="btn_6"):
    username = cmd_6.strip().lstrip("@")
    if not username:
        st.warning("Enter a IP first.")
        raw_ip = input("Enter IP (e.g. 192.168.0.1): ").strip()

try:
    network = ipaddress.ip_network(f"{raw_ip}/24", strict=False)
except ValueError:
    print(f"Invalid IP: {raw_ip}")
    raise SystemExit(1)

is_windows = platform.system().lower() == "windows"
hosts = [str(ip) for ip in network.hosts()]


def resolve_hostname(ip_str: str) -> str:
    try:
        host, _, _ = socket.gethostbyaddr(ip_str)
        return host
    except (socket.herror, socket.gaierror, OSError):
        return "-"


def scan_host(ip_str: str) -> tuple[str, str] | None:
    cmd = (
        ["ping", "-n", "1", "-w", "500", ip_str]
        if is_windows
        else ["ping", "-c", "1", "-W", "1", ip_str]
    )
    result = subprocess.run(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if result.returncode != 0:
        return None
    return ip_str, resolve_hostname(ip_str)


found = []
with ThreadPoolExecutor(max_workers=64) as pool:
    futures = [pool.submit(scan_host, ip) for ip in hosts]
    for future in as_completed(futures):
        entry = future.result()
        if entry:
            ip, hostname = entry
            found.append((ip, hostname))
            print(f"{ip:<16} {hostname}")
            
