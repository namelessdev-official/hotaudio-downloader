#!/usr/bin/env python3
import os
import sys
import json
import argparse
import subprocess
import urllib.request
import urllib.error
import tempfile
import re

# Ensure hotaudio_crypto_helper.js is present or write it out if needed
CRYPTO_HELPER_JS = "hotaudio_crypto_helper.js"

def check_node():
    """Ensure node.js is installed."""
    try:
        subprocess.run(["node", "-v"], capture_output=True, check=True)
    except (subprocess.SubprocessError, FileNotFoundError):
        print("Error: Node.js is required to run this script. Please install Node.js.", file=sys.stderr)
        sys.exit(1)

def run_helper(args):
    """Run the Node.js crypto helper script."""
    cmd = ["node", CRYPTO_HELPER_JS] + args
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        # Check if the output has a JSON error
        try:
            err_obj = json.loads(result.stderr)
            if "error" in err_obj:
                print(f"Crypto Error: {err_obj['error']}", file=sys.stderr)
                sys.exit(1)
        except json.JSONDecodeError:
            pass
        print(f"Error executing crypto helper: {result.stderr or result.stdout}", file=sys.stderr)
        sys.exit(1)
    return result.stdout.strip()

def extract_ha_state(html_content):
    """Extract __ha_state value from the HTML content."""
    match = re.search(r'var\s+__ha_state\s*=\s*"([^"]+)"', html_content)
    if not match:
        # Try alternate pattern
        match = re.search(r'__ha_state\s*=\s*"([^"]+)"', html_content)
    if not match:
        raise ValueError("Could not find __ha_state in HTML content")
    return match.group(1)

def progress_hook(count, block_size, total_size):
    """Simple text-based progress bar for downloading."""
    if total_size <= 0:
        return
    downloaded = count * block_size
    percent = min(100, int(downloaded * 100 / total_size))
    bar_length = 45
    filled_length = int(bar_length * percent / 100)
    bar = '=' * filled_length + '-' * (bar_length - filled_length)
    sys.stdout.write(f"\rDownloading .hax: [{bar}] {percent}% ({downloaded / 1024 / 1024:.2f}MB/{total_size / 1024 / 1024:.2f}MB)")
    sys.stdout.flush()

def main():
    parser = argparse.ArgumentParser(
        description="HotAudio .hax Decrypter and Downloader",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Download and decrypt using a local HTML file
  python3 hotaudio_downloader.py index.clean.html

  # Download and decrypt using a HotAudio URL
  python3 hotaudio_downloader.py https://hotaudio.com/p/18084

  # Decrypt an already downloaded local .hax file offline using a saved keys JSON
  python3 hotaudio_downloader.py index.clean.html --hax audio.hax --keys saved_keys.json
"""
    )
    parser.add_argument("source", help="Path to local HTML file, or HotAudio post URL")
    parser.add_argument("-f", "--hax", help="Path to local .hax file (optional, if already downloaded)")
    parser.add_argument("-k", "--keys", help="Path to local keys.json file or raw JSON string (optional, for offline decryption)")
    parser.add_argument("-o", "--out", help="Path to output .m4a file (optional)")
    parser.add_argument("--save-keys", help="Path to save the fetched segment keys as a JSON file")

    args = parser.parse_value = parser.parse_args()

    check_node()

    # Determine if source is a URL or a file
    html_content = ""
    if args.source.startswith("http://") or args.source.startswith("https://"):
        print(f"Fetching webpage from {args.source}...")
        try:
            req = urllib.request.Request(
                args.source,
                headers={'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)'}
            )
            with urllib.request.urlopen(req) as response:
                html_content = response.read().decode('utf-8', errors='ignore')
        except urllib.error.URLError as e:
            print(f"Error fetching URL: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        if not os.path.exists(args.source):
            print(f"Error: Local HTML file not found at {args.source}", file=sys.stderr)
            sys.exit(1)
        with open(args.source, "r", encoding="utf-8", errors="ignore") as f:
            html_content = f.read()

    # Step 1: Extract __ha_state
    try:
        state_b64 = extract_ha_state(html_content)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    # Step 2: Decrypt __ha_state
    print("Decrypting state metadata...")
    state_json_str = run_helper(["decrypt_state", state_b64])
    state = json.loads(state_json_str)

    # Get track details
    tid = state["order"][0]
    track = state["tracks"][str(tid)]
    track_title = track["title"]
    print(f"\nTrack found: {track_title} (ID: {tid})")
    print(f"Post ID (PID): {state['pid']}")

    # Set default output path if not provided
    out_file = args.out
    if not out_file:
        # Clean title for filename
        clean_title = re.sub(r'[\\/*?:"<>|]', "", track_title)
        if clean_title.lower().endswith(".mp3"):
            clean_title = clean_title[:-4]
        out_file = clean_title + ".m4a"

    segment_keys = None

    # Step 3: Get segment keys (either from arguments, or fetch online)
    if args.keys:
        print("Using provided segment keys...")
        if os.path.exists(args.keys):
            with open(args.keys, "r") as kf:
                segment_keys = json.load(kf)
        else:
            try:
                segment_keys = json.loads(args.keys)
            except json.JSONDecodeError:
                print("Error: --keys parameter is neither a valid file path nor a valid JSON string.", file=sys.stderr)
                sys.exit(1)
    else:
        # Fetch keys online
        print("Preparing cryptographic key exchange payload...")
        payload_meta_str = run_helper(["get_listen_payload", state_json_str, str(tid)])
        payload_meta = json.loads(payload_meta_str)

        headers = {
            'X-Signature': payload_meta['signature'],
            'X-Key': payload_meta['clientPublicKeyHex'],
            'Content-Type': 'application/vnd.hotaudio.crypt+json',
            'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)'
        }
        import base64
        body_bytes = base64.b64decode(payload_meta['encryptedBodyB64']) if 'encryptedBodyB64' in payload_meta else b""

        print("Requesting decryption keys from HotAudio API...")
        try:
            req = urllib.request.Request(
                "https://hotaudio.com/api/v1/audio/listen",
                data=body_bytes,
                headers=headers,
                method="POST"
            )
            with urllib.request.urlopen(req) as response:
                response_bytes = response.read()
        except urllib.error.URLError as e:
            print(f"\nNetwork Error: Could not connect to HotAudio API ({e}).", file=sys.stderr)
            print("If you are offline or blocked, you must provide offline keys using --keys.", file=sys.stderr)
            sys.exit(1)

        response_b64 = base64.b64encode(response_bytes).decode('utf-8')
        
        print("Decrypting API response...")
        decrypted_res_str = run_helper([
            "decrypt_listen_response",
            response_b64,
            payload_meta['localEeHex'],
            payload_meta['localNonceHex']
        ])
        decrypted_res = json.loads(decrypted_res_str)

        segment_keys = decrypted_res['keys']
        hax_url = decrypted_res['url']

        if args.save_keys:
            with open(args.save_keys, "w") as kf:
                json.dump(segment_keys, kf, indent=2)
            print(f"Decryption keys saved to {args.save_keys}")

    # Step 4: Handle .hax file (either download, or use local)
    hax_path = args.hax
    temp_hax = None
    if not hax_path:
        if 'hax_url' not in locals():
            print("Error: No local .hax file provided, and cannot download because keys/url were not fetched online.", file=sys.stderr)
            sys.exit(1)
        print(f"Downloading .hax file from: {hax_url}")
        fd, temp_hax = tempfile.mkstemp(suffix=".hax")
        os.close(fd)
        try:
            req = urllib.request.Request(
                hax_url,
                headers={'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)'}
            )
            with urllib.request.urlopen(req) as response:
                total_size = int(response.info().get('Content-Length', 0))
                with open(temp_hax, 'wb') as local_file:
                    block_size = 8192
                    count = 0
                    while True:
                        block = response.read(block_size)
                        if not block:
                            break
                        local_file.write(block)
                        count += 1
                        progress_hook(count, block_size, total_size)
            print() # Print new line after progress bar
            hax_path = temp_hax
        except Exception as e:
            print(f"\nError downloading .hax file: {e}", file=sys.stderr)
            if os.path.exists(temp_hax):
                os.remove(temp_hax)
            sys.exit(1)

    # Step 5: Decrypt the .hax file to output .m4a
    print(f"Decrypting {hax_path} to {out_file}...")
    decrypt_result_str = run_helper([
        "decrypt_file",
        hax_path,
        json.dumps(segment_keys),
        out_file
    ])
    decrypt_result = json.loads(decrypt_result_str)

    if temp_hax and os.path.exists(temp_hax):
        os.remove(temp_hax)

    if decrypt_result.get("success"):
        print(f"\nSuccess! Decrypted {decrypt_result['count']} audio segments.")
        print(f"Saved final M4A audio to: {os.path.abspath(out_file)}")
    else:
        print("Decryption failed.", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
