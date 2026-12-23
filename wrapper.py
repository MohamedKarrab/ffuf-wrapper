
#!/usr/bin/env python3

import os
import sys
import re
import json
import csv
import time
import signal
import tempfile
import subprocess
import threading
import queue
import shutil
from html import escape

IS_WINDOWS = os.name == "nt"

if not IS_WINDOWS:
    import pty
    import termios


# ==================================================
# CONFIGURATION
# ==================================================

OVERLAP = 40
RETRY_DELAY = 5

MAX_CONSECUTIVE_RECOVERIES = 5
SUCCESS_PROGRESS_THRESHOLD = 100

AIRPLANE_ENABLE = [
    "su", "-c", "cmd connectivity airplane-mode enable"
]

AIRPLANE_DISABLE = [
    "su", "-c", "cmd connectivity airplane-mode disable"
]

SUPPORTED_FORMATS = {
    "json", "ejson", "html", "md", "csv", "ecsv"
}


# ==================================================
# ARGUMENTS
# ==================================================

args = sys.argv[1:]

TEST_MODE = "--test" in args

if TEST_MODE:
    args.remove("--test")


def die(message):
    sys.exit(f"[!] {message}")


def get_arg(arguments, flag, default=None):
    try:
        return arguments[arguments.index(flag) + 1]
    except (ValueError, IndexError):
        return default


def remove_option(arguments, flag, takes_value=True):
    result = []
    i = 0

    while i < len(arguments):
        if arguments[i] == flag:
            i += 2 if takes_value else 1
        else:
            result.append(arguments[i])
            i += 1

    return result


if not args:
    die(
        "Usage: python wrapper.py -u URL -w WORDLIST "
        "-o OUTPUT [--test]"
    )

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

# Remove wrapper-managed arguments.
clean_args = args.copy()
clean_args = remove_option(clean_args, "-w")
clean_args = remove_option(clean_args, "-o")
clean_args = remove_option(clean_args, "-of")
clean_args = remove_option(clean_args, "-s", False)

if IS_WINDOWS and not TEST_MODE:
    die(
        "Real airplane-mode recovery requires Linux/Termux. "
        "Use --test on Windows."
    )


# ==================================================
# STATE
# ==================================================

results = {}

offset = 0
furthest_progress = 0
last_recovery_progress = 0
consecutive_recoveries = 0

ANSI_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))"
)


# ==================================================
# COMMAND EXECUTION
# ==================================================

def run_command(command, description, timeout=15):
    print(f"[+] {description}", flush=True)

    try:
        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout
        )

        if result.stdout.strip():
            print(result.stdout.strip(), flush=True)

        if result.returncode != 0:
            print(
                f"[!] Command failed with exit code "
                f"{result.returncode}",
                flush=True
            )
            return False

        return True

    except subprocess.TimeoutExpired:
        print("[!] Command timed out.", flush=True)
        return False

    except OSError as e:
        print(f"[!] Could not execute command: {e}", flush=True)
        return False


# ==================================================
# AIRPLANE MODE
# ==================================================

def cycle_airplane_mode():

    if TEST_MODE:
        print(
            "\n[TEST] Error detected: simulating network recovery.",
            flush=True
        )

        print("[TEST] Would enable airplane mode.", flush=True)
        print("[TEST] Waiting 1 second...", flush=True)
        time.sleep(1)

        print("[TEST] Would disable airplane mode.", flush=True)
        print("[TEST] Waiting 3 seconds...", flush=True)
        time.sleep(3)

        print(
            "[TEST] Simulated network recovery completed.",
            flush=True
        )

        return True

    enabled = run_command(
        AIRPLANE_ENABLE,
        "Enabling airplane mode..."
    )

    if not enabled:
        print("[!] Could not enable airplane mode.", flush=True)
        return False

    time.sleep(1)

    disabled = run_command(
        AIRPLANE_DISABLE,
        "Disabling airplane mode..."
    )

    if not disabled:
        print(
            "[!] WARNING: Airplane mode may still be enabled.",
            flush=True
        )
        return False

    print(
        "[+] Waiting 3 seconds for network recovery...",
        flush=True
    )

    time.sleep(3)

    return True


# ==================================================
# RESULT HANDLING
# ==================================================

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
        fields = [
            "url", "status", "length",
            "words", "lines", "duration"
        ]

        with open(output_file, "w") as f:
            f.write(
                "<!DOCTYPE html><html><head>"
                "<meta charset='utf-8'>"
                "<title>ffuf results</title></head><body>"
                "<h1>ffuf results</h1>"
                f"<p>Total findings: {len(data)}</p>"
                "<table border='1'><thead><tr>"
            )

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


# ==================================================
# OUTPUT PARSING
# ==================================================

def parse_line(line, state, attempt_offset):
    global furthest_progress

    clean = ANSI_RE.sub("", line)

    progress_match = re.search(
        r"Progress:\s*\[(\d+)/(\d+)\]",
        clean
    )

    if progress_match:
        local_progress = int(progress_match.group(1))

        absolute_progress = min(
            total,
            attempt_offset + local_progress
        )

        furthest_progress = max(
            furthest_progress,
            absolute_progress
        )

        state["progress"] = local_progress

    error_match = re.search(
        r"Errors:\s*(\d+)",
        clean
    )

    if error_match:
        errors = int(error_match.group(1))

        if errors > state["errors"]:
            state["errors"] = errors

            print("\n[!] Error counter increased.", flush=True)

            return True

        state["errors"] = errors

    return False


def process_output_chunk(chunk, buffer, state, attempt_offset):
    buffer += chunk

    lines = re.split(r"[\r\n]+", buffer)
    buffer = lines.pop()

    detected_error = False

    for line in lines:
        if parse_line(line, state, attempt_offset):
            detected_error = True

    return buffer, detected_error


# ==================================================
# PROCESS OUTPUT READER
# ==================================================

class TerminalOutput:
    records = re.compile(
        r"\x1b\[[012]?K|\r|\n|:: Progress:[^\r\n]*?:: Errors:\s*\d+\s*::"
    )

    def __init__(self, stream):
        self.stream = stream
        self.buffer = ""
        self.progress_width = 0

    def clear_progress(self):
        if self.progress_width:
            self.stream.write("\r" + " " * self.progress_width + "\r")
            self.progress_width = 0

    def write(self, chunk):
        self.buffer += chunk

        while match := self.records.search(self.buffer):
            record = match.group()
            prefix = self.buffer[:match.start()]
            self.buffer = self.buffer[match.end():]

            if record.startswith("\x1b") or record == "\r":
                self.buffer = prefix + self.buffer
                continue

            if prefix or (record == "\n" and not self.progress_width):
                self.clear_progress()
                self.stream.write(prefix + "\n")

            if record.startswith(":: Progress:"):
                self.clear_progress()
                if self.stream.isatty():
                    width = shutil.get_terminal_size().columns - 1
                    record = record[:max(1, width)]
                    self.stream.write(record)
                    self.progress_width = len(record)
                else:
                    self.stream.write(record + "\n")

        self.stream.flush()

    def finish(self):
        if self.buffer:
            self.clear_progress()
            self.stream.write(self.buffer + "\n")
            self.buffer = ""
        elif self.progress_width:
            self.stream.write("\n")
            self.progress_width = 0

        self.stream.flush()


def start_ffuf(command):
    output_queue = queue.Queue()

    if IS_WINDOWS:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP
        )

        def reader():
            try:
                while True:
                    chunk = process.stdout.read(1)

                    if not chunk:
                        break

                    output_queue.put(chunk)

            except (OSError, ValueError):
                pass

            finally:
                output_queue.put(None)

        thread = threading.Thread(
            target=reader,
            daemon=True
        )

        thread.start()

        return process, output_queue, thread, None

    master, slave = pty.openpty()

    try:
        attrs = termios.tcgetattr(slave)
        attrs[1] &= ~termios.OPOST

        termios.tcsetattr(
            slave,
            termios.TCSANOW,
            attrs
        )

    except (OSError, termios.error):
        pass

    process = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=slave,
        stderr=slave,
        close_fds=True
    )

    os.close(slave)

    def reader():
        try:
            while True:
                chunk = os.read(master, 4096)

                if not chunk:
                    break

                output_queue.put(chunk)

        except OSError:
            pass

        finally:
            output_queue.put(None)

    thread = threading.Thread(
        target=reader,
        daemon=True
    )

    thread.start()

    return process, output_queue, thread, master


# ==================================================
# PROCESS INTERRUPTION
# ==================================================

def interrupt_process(process):

    if process.poll() is not None:
        return

    try:
        if IS_WINDOWS:
            process.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            process.send_signal(signal.SIGINT)

        process.wait(timeout=3)

    except subprocess.TimeoutExpired:
        process.terminate()

        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

    except OSError:
        process.terminate()


# ==================================================
# MAIN SCAN
# ==================================================

try:

    while offset < total:

        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".txt",
            delete=False
        ) as tmp:
            tmp.writelines(words[offset:])
            temp_wordlist = tmp.name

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

        state = {
            "progress": 0,
            "errors": 0
        }

        buffer = ""
        terminal_output = TerminalOutput(sys.stdout)
        restart = False
        interrupt_time = None

        command = ["ffuf"] + run_args

        process = None
        output_queue = None
        reader_thread = None
        master = None

        try:
            process, output_queue, reader_thread, master = (
                start_ffuf(command)
            )

            output_finished = False

            while True:

                try:
                    item = output_queue.get(timeout=0.1)

                    if item is None:
                        output_finished = True
                        continue

                    chunk = item.decode(
                        "utf-8",
                        errors="replace"
                    )

                except queue.Empty:
                    chunk = None

                if chunk:
                    terminal_output.write(chunk)

                    buffer, detected_error = process_output_chunk(
                        chunk,
                        buffer,
                        state,
                        offset
                    )

                    if detected_error and not restart:
                        restart = True
                        interrupt_time = time.monotonic()

                        print(
                            "\n[!] Interrupting ffuf gracefully...",
                            flush=True
                        )

                        interrupt_process(process)

                if (
                    restart
                    and process.poll() is None
                    and interrupt_time is not None
                    and time.monotonic() - interrupt_time > 3
                ):
                    process.terminate()

                if process.poll() is not None and output_finished:
                    break

            reader_thread.join(timeout=2)
            terminal_output.finish()

            if buffer:
                if parse_line(buffer, state, offset):
                    restart = True

            process.wait()

        except KeyboardInterrupt:
            terminal_output.finish()
            print("\n[!] Stopping ffuf...", flush=True)

            if process and process.poll() is None:
                interrupt_process(process)

            raise

        finally:
            if process and process.poll() is None:
                interrupt_process(process)

            if master is not None:
                try:
                    os.close(master)
                except OSError:
                    pass

            add_results(attempt_output)
            export_results()

            if os.path.exists(attempt_output):
                os.unlink(attempt_output)

            if os.path.exists(temp_wordlist):
                os.unlink(temp_wordlist)

        # ------------------------------------------
        # RECOVERY
        # ------------------------------------------

        if restart:

            if (
                furthest_progress - last_recovery_progress
                >= SUCCESS_PROGRESS_THRESHOLD
            ):
                consecutive_recoveries = 0

                print(
                    "\n[+] Successful progress threshold reached. "
                    "Recovery counter reset.",
                    flush=True
                )

            consecutive_recoveries += 1

            print(
                f"\n[!] Recovery attempt "
                f"{consecutive_recoveries}/"
                f"{MAX_CONSECUTIVE_RECOVERIES}",
                flush=True
            )

            if consecutive_recoveries >= MAX_CONSECUTIVE_RECOVERIES:
                print(
                    "\n[!] Maximum consecutive recoveries reached. "
                    "Stopping scan.",
                    flush=True
                )
                break

            last_recovery_progress = furthest_progress

            offset = max(
                0,
                offset + state["progress"] - OVERLAP
            )

            print(
                "\n[+] Results saved.",
                flush=True
            )

            if not cycle_airplane_mode():
                print(
                    "[!] Network recovery failed. Stopping scan.",
                    flush=True
                )
                break

            print(
                f"\n[+] Restarting in {RETRY_DELAY}s..."
                f"\n[+] Resume position: {offset}/{total}",
                flush=True
            )

            time.sleep(RETRY_DELAY)

        else:
            break

except KeyboardInterrupt:
    print("\n[!] Scan interrupted by user.", flush=True)

finally:
    export_results()

    print("\n[+] Scan finished.")
    print(f"[+] Results: {output_file}")
    print(f"[+] Format: {output_format}")
    print(f"[+] Unique findings: {len(results)}")
