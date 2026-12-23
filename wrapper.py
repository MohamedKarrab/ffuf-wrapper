
#!/usr/bin/env python3

import os
import sys
import re
import json
import csv
import time
import pty
import select
import signal
import tempfile
import subprocess
from html import escape

# --------------------------------------------------
# Configuration
# --------------------------------------------------

OVERLAP = 40
RETRY_DELAY = 5

MAX_CONSECUTIVE_RECOVERIES = 5
SUCCESS_PROGRESS_THRESHOLD = 100

SUPPORTED_FORMATS = {
    "json", "ejson", "html", "md", "csv", "ecsv"
}


def die(message):
    sys.exit(f"[!] {message}")


def get_arg(args, flag, default=None):
    try:
        return args[args.index(flag) + 1]
    except (ValueError, IndexError):
        return default


def remove_option(args, flag, takes_value=True):
    result = []
    i = 0

    while i < len(args):
        if args[i] == flag:
            i += 2 if takes_value else 1
        else:
            result.append(args[i])
            i += 1

    return result


# --------------------------------------------------
# Arguments
# --------------------------------------------------

args = sys.argv[1:]

if not args:
    die("Usage: python3 wrapper.py -u URL -w WORDLIST -o OUTPUT")

output_file = get_arg(args, "-o")
wordlist_arg = get_arg(args, "-w")
output_format = get_arg(args, "-of", "md")

if not output_file:
    die("-o <output-file> is mandatory")

if not wordlist_arg:
    die("-w <wordlist> is mandatory")

if output_format not in SUPPORTED_FORMATS:
    die(f"Unsupported output format: {output_format}")

parts = wordlist_arg.split(":", 1)

wordlist = parts[0]
keyword = parts[1] if len(parts) > 1 else "FUZZ"

if not os.path.isfile(wordlist):
    die(f"Wordlist not found: {wordlist}")

with open(wordlist, "r", errors="replace") as f:
    words = f.readlines()

total = len(words)

if total == 0:
    die("Wordlist is empty")


# Remove wrapper-controlled options.
# Remove -s because we want the full ffuf output.

clean_args = args.copy()

clean_args = remove_option(clean_args, "-w")
clean_args = remove_option(clean_args, "-o")
clean_args = remove_option(clean_args, "-of")
clean_args = remove_option(clean_args, "-s", False)


# --------------------------------------------------
# Global scan state
# --------------------------------------------------

results = {}

offset = 0

consecutive_recoveries = 0

# Furthest absolute wordlist position observed
furthest_progress = 0

# Progress position recorded at the previous recovery
last_recovery_progress = 0

stop_scan = False


# --------------------------------------------------
# Result handling
# --------------------------------------------------

def result_key(result):
    stable = {
        k: v for k, v in result.items()
        if k != "duration"
    }

    return json.dumps(stable, sort_keys=True)


def add_results(json_file):
    if not os.path.isfile(json_file):
        return

    try:
        with open(json_file, "r") as f:
            data = json.load(f)

        for result in data.get("results", []):
            results[result_key(result)] = result

    except (json.JSONDecodeError, OSError) as e:
        print(
            f"\n[!] Could not read attempt results: {e}",
            flush=True
        )


def export_results():
    data = list(results.values())

    if output_format in ("json", "ejson"):

        with open(output_file, "w") as f:
            json.dump({"results": data}, f, indent=2)

    elif output_format == "md":

        with open(output_file, "w") as f:
            f.write("# ffuf results\n\n")
            f.write(f"Total findings: {len(data)}\n\n")

            f.write(
                "| URL | Status | Length | Words | Lines | Duration |\n"
            )

            f.write(
                "|---|---:|---:|---:|---:|---:|\n"
            )

            for r in data:
                f.write(
                    f"| {r.get('url', '')} "
                    f"| {r.get('status', '')} "
                    f"| {r.get('length', '')} "
                    f"| {r.get('words', '')} "
                    f"| {r.get('lines', '')} "
                    f"| {r.get('duration', '')} |\n"
                )

    elif output_format in ("csv", "ecsv"):

        fields = [
            "url", "status", "length", "words",
            "lines", "content-type", "redirectlocation",
            "host", "duration", "input"
        ]

        with open(output_file, "w", newline="") as f:

            writer = csv.DictWriter(
                f,
                fieldnames=fields,
                extrasaction="ignore"
            )

            writer.writeheader()

            for r in data:
                row = r.copy()

                if isinstance(row.get("input"), dict):
                    row["input"] = json.dumps(row["input"])

                writer.writerow(row)

    elif output_format == "html":

        with open(output_file, "w") as f:

            f.write(
                "<!DOCTYPE html><html><head>"
                "<meta charset='utf-8'>"
                "<title>ffuf results</title></head><body>"
                "<h1>ffuf results</h1>"
                f"<p>Total findings: {len(data)}</p>"
                "<table border='1'><thead><tr>"
            )

            fields = [
                "url", "status", "length",
                "words", "lines", "duration"
            ]

            for field in fields:
                f.write(f"<th>{escape(field)}</th>")

            f.write("</tr></thead><tbody>")

            for r in data:
                f.write("<tr>")

                for field in fields:
                    f.write(
                        f"<td>{escape(str(r.get(field, '')))}</td>"
                    )

                f.write("</tr>")

            f.write("</tbody></table></body></html>")


# --------------------------------------------------
# Continuous progress tracking
# --------------------------------------------------

ANSI_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))"
)


def track_progress(line, current_offset):
    global furthest_progress

    clean = ANSI_RE.sub("", line)

    match = re.search(
        r"Progress:\s*\[(\d+)/(\d+)\]",
        clean
    )

    if match:
        progress = int(match.group(1))

        absolute_progress = min(
            total,
            current_offset + progress
        )

        furthest_progress = max(
            furthest_progress,
            absolute_progress
        )


# --------------------------------------------------
# Error detection
# --------------------------------------------------

def parse_line(line, state):
    clean = ANSI_RE.sub("", line)

    # Progress
    match = re.search(
        r"Progress:\s*\[(\d+)/(\d+)\]",
        clean
    )

    if match:
        state["progress"] = int(match.group(1))

    # Error counter
    match = re.search(
        r"Errors:\s*(\d+)",
        clean
    )

    if match:
        errors = int(match.group(1))

        if errors > state["errors"]:

            state["errors"] = errors

            print(
                "\n[!] Error detected. Initiating recovery procedure...",
                flush=True
            )

            return True

        state["errors"] = errors

    return False


# --------------------------------------------------
# Airplane mode recovery
# --------------------------------------------------

def cycle_airplane_mode():

    print(
        "\n[!] Initiating mobile network recovery...",
        flush=True
    )

    try:

        enable = subprocess.run(
            [
                "su",
                "-c",
                "cmd connectivity airplane-mode enable"
            ],
            capture_output=True,
            text=True,
            timeout=15
        )

        if enable.returncode != 0:

            print(
                "[!] Failed to enable airplane mode.",
                flush=True
            )

            if enable.stderr.strip():
                print(enable.stderr.strip(), flush=True)

            return False

        print(
            "[+] Airplane mode enabled.",
            flush=True
        )

        time.sleep(1)

        disable = subprocess.run(
            [
                "su",
                "-c",
                "cmd connectivity airplane-mode disable"
            ],
            capture_output=True,
            text=True,
            timeout=15
        )

        if disable.returncode != 0:

            print(
                "[!] Failed to disable airplane mode!",
                flush=True
            )

            if disable.stderr.strip():
                print(disable.stderr.strip(), flush=True)

            return False

        print(
            "[+] Airplane mode disabled.",
            flush=True
        )

        print(
            "[*] Waiting 3 seconds for mobile network recovery...",
            flush=True
        )

        time.sleep(3)

        print(
            "[+] Mobile network recovery completed.",
            flush=True
        )

        return True

    except subprocess.TimeoutExpired:

        print(
            "[!] Airplane mode command timed out.",
            flush=True
        )

        return False

    except OSError as e:

        print(
            f"[!] Airplane mode execution failed: {e}",
            flush=True
        )

        return False


# --------------------------------------------------
# Main scan loop
# --------------------------------------------------

try:

    while offset < total:

        # Create remaining wordlist for this attempt

        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".txt",
            delete=False
        ) as tmp:

            tmp.writelines(words[offset:])
            temp_wordlist = tmp.name

        # Temporary JSON output for this attempt

        fd, attempt_output = tempfile.mkstemp(suffix=".json")

        os.close(fd)
        os.unlink(attempt_output)

        run_args = clean_args + [
            "-w", f"{temp_wordlist}:{keyword}",
            "-o", attempt_output,
            "-of", "json"
        ]

        print(
            f"\n[+] Starting scan: {offset}/{total}",
            flush=True
        )

        master, slave = pty.openpty()

        process = subprocess.Popen(
            ["ffuf"] + run_args,
            stdin=subprocess.DEVNULL,
            stdout=slave,
            stderr=slave,
            close_fds=True
        )

        os.close(slave)

        state = {
            "progress": 0,
            "errors": 0
        }

        buffer = ""
        restart = False
        interrupt_time = None

        try:

            while True:

                ready, _, _ = select.select(
                    [master], [], [], 0.1
                )

                if ready:

                    try:

                        chunk = os.read(master, 4096).decode(
                            "utf-8",
                            errors="replace"
                        )

                    except OSError:
                        break

                    if not chunk:
                        break

                    # Forward ALL ffuf output

                    sys.stdout.write(chunk)
                    sys.stdout.flush()

                    # Parse the same output without hiding it

                    buffer += chunk

                    lines = re.split(r"[\r\n]+", buffer)
                    buffer = lines.pop()

                    for line in lines:

                        # Track progress continuously
                        track_progress(line, offset)

                        if parse_line(line, state) and not restart:

                            restart = True

                            # Graceful stop, allowing ffuf to save results

                            process.send_signal(signal.SIGINT)

                            interrupt_time = time.monotonic()

                            break

                # Force termination only if graceful shutdown hangs

                if restart and process.poll() is None:

                    if (
                        interrupt_time is not None
                        and time.monotonic() - interrupt_time > 3
                    ):

                        process.terminate()

                if process.poll() is not None:

                    # Drain remaining PTY output

                    try:

                        while True:

                            ready, _, _ = select.select(
                                [master], [], [], 0
                            )

                            if not ready:
                                break

                            chunk = os.read(master, 4096).decode(
                                "utf-8",
                                errors="replace"
                            )

                            if not chunk:
                                break

                            sys.stdout.write(chunk)
                            sys.stdout.flush()

                            buffer += chunk

                            lines = re.split(r"[\r\n]+", buffer)
                            buffer = lines.pop()

                            for line in lines:

                                # Continue tracking progress during drain
                                track_progress(line, offset)

                                if not restart:

                                    if parse_line(line, state):
                                        restart = True

                    except OSError:
                        pass

                    # Process any remaining unterminated output
                    if buffer:

                        track_progress(buffer, offset)

                        if not restart:
                            if parse_line(buffer, state):
                                restart = True

                    break

            process.wait()

        except KeyboardInterrupt:

            print(
                "\n[!] Stopping ffuf...",
                flush=True
            )

            if process.poll() is None:

                process.send_signal(signal.SIGINT)

                try:
                    process.wait(timeout=3)

                except subprocess.TimeoutExpired:

                    process.terminate()
                    process.wait()

            raise

        finally:

            os.close(master)

            # Import results from this attempt

            add_results(attempt_output)

            # Update the SAME final output file

            export_results()

            if os.path.exists(attempt_output):
                os.unlink(attempt_output)

            os.unlink(temp_wordlist)

        # --------------------------------------------------
        # Recovery management
        # --------------------------------------------------

        if restart:

            # Update absolute progress using the latest state

            current_absolute_progress = min(
                total,
                offset + state["progress"]
            )

            furthest_progress = max(
                furthest_progress,
                current_absolute_progress
            )

            # Calculate progress since previous recovery

            successful_progress = (
                furthest_progress - last_recovery_progress
            )

            # Reset consecutive recovery counter after
            # meaningful successful progress

            if successful_progress >= SUCCESS_PROGRESS_THRESHOLD:

                if consecutive_recoveries > 0:

                    print(
                        "\n[+] Meaningful scan progress detected "
                        f"({successful_progress} words).",
                        flush=True
                    )

                    print(
                        "[+] Consecutive recovery counter reset.",
                        flush=True
                    )

                consecutive_recoveries = 0

            # Calculate next resume position

            new_offset = max(
                0,
                offset + state["progress"] - OVERLAP
            )

            # Prevent repeated restarts at the same position

            if new_offset <= offset and offset < total:

                new_offset = min(
                    total,
                    offset + 1
                )

            offset = new_offset

            # Count this recovery trigger

            consecutive_recoveries += 1

            last_recovery_progress = furthest_progress

            print(
                f"\n[!] Consecutive recovery attempts: "
                f"{consecutive_recoveries}/"
                f"{MAX_CONSECUTIVE_RECOVERIES}",
                flush=True
            )

            print(
                f"[+] Resume position: {offset}/{total}",
                flush=True
            )

            # Strict recovery limit:
            # The fifth consecutive error stops the scan.
            # No additional airplane-mode cycle is performed.

            if consecutive_recoveries >= MAX_CONSECUTIVE_RECOVERIES:

                print(
                    "\n[!] Maximum consecutive recovery attempts reached.",
                    flush=True
                )

                print(
                    "[!] Stopping scan to prevent an endless recovery loop.",
                    flush=True
                )

                stop_scan = True
                break

            # Reset mobile network before resuming

            cycle_airplane_mode()

            print(
                "\n[+] Resuming ffuf scan...",
                flush=True
            )

        else:

            break


except KeyboardInterrupt:

    print(
        "\n[!] Scan interrupted by user.",
        flush=True
    )

finally:

    export_results()

    print("\n[+] Scan finished.")

    if stop_scan:
        print("[!] Scan stopped: recovery limit reached.")

    print(f"[+] Results: {output_file}")
    print(f"[+] Format: {output_format}")
    print(f"[+] Unique findings: {len(results)}")
    print(f"[+] Consecutive recovery attempts: {consecutive_recoveries}")
