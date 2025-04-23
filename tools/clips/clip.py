#!/usr/bin/env python3
"""
Create video clips from openpilot drives using ffmpeg.

Requirements:
    pip install ffmpeg-python

Usage:
    ./clip.py route/segment--hash/start:end --title "Description"
"""

import os
import sys
import time
import argparse
import subprocess
import signal
from pathlib import Path
from typing import Tuple, Optional

import ffmpeg

# Define constants
DEFAULT_BITRATE = "8M"
DEFAULT_DURATION = 60  # seconds

def parse_segment_format(segment_str: str) -> Tuple[str, str, int, int]:
    """Parse segment string format: route_name/segment_num--hash/start:end"""
    try:
        # Handle case where time range might be included at the end
        parts = segment_str.split('/')

        # Extract time range if present
        if ':' in parts[-1]:
            time_range = parts.pop()
            start, end = map(int, time_range.split(':'))
        else:
            # Check if last part is just a number (time)
            try:
                time_val = int(parts[-1])
                time_range = parts.pop()
                start = 0
                end = time_val
            except ValueError:
                # No time range
                start = 0
                end = DEFAULT_DURATION

        # Join the remaining parts as the route
        route = '/'.join(parts)

        return route, "", start, end
    except Exception as e:
        # If parsing fails, return defaults
        print(f"Warning: Invalid segment format: {e}. Using defaults.")
        return segment_str, "", 0, DEFAULT_DURATION

def find_executable(name):
    """Find an executable in the current directory structure"""
    # Try common locations
    paths = [
        Path(f"selfdrive/ui/{name}").absolute(),  # Standard path
        Path(f"selfdrive/ui/build/{name}").absolute(),  # Build directory
        Path(f"build/{name}").absolute(),  # Top-level build
    ]

    # Also search the entire directory (could be slow on large repos)
    paths.extend(Path().glob(f"**/{name}"))

    for path in paths:
        if path.exists() and os.access(path, os.X_OK):
            return path

    return None

def create_clip(segment_str: str, title: Optional[str] = None, bitrate: str = DEFAULT_BITRATE) -> None:
    route, _, start_time, end_time = parse_segment_format(segment_str)

    print(f"Creating clip from route '{route}' (time range: {start_time}-{end_time}s)")

    # Create output filename
    safe_filename = route.replace('/', '_').replace('--', '_')
    output_path = Path(f"{safe_filename}_{start_time}_{end_time}.mp4")

    # Check for binaries
    replay_binary = Path("tools/replay/replay").absolute()

    if not replay_binary.exists():
        print(f"Error: Replay binary not found at {replay_binary}")
        return

    # Find the UI binary
    ui_binary = find_executable("ui")
    if not ui_binary:
        print("Warning: UI binary not found. Will only run replay.")
    else:
        print(f"Found UI binary at {ui_binary}")

    # Start the replay process
    replay_cmd = [
        str(replay_binary),
        route,
        "--start", str(start_time),
        "--no-loop"
    ]

    print(f"Starting replay with: {' '.join(replay_cmd)}")

    # Variables for tracking subprocesses
    replay_process = None
    ui_process = None

    try:
        # Start replay process
        replay_process = subprocess.Popen(
            replay_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )

        print(f"Replay process started with PID {replay_process.pid}")

        # Give replay time to start
        time.sleep(3)

        # Start UI process if found
        if ui_binary:
            # Set environment variables for UI
            env = os.environ.copy()
            env["REPLAY"] = "1"

            ui_cmd = [str(ui_binary)]
            print(f"Starting UI with: {' '.join(ui_cmd)}")

            ui_process = subprocess.Popen(
                ui_cmd,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )

            print(f"UI process started with PID {ui_process.pid}")

            # Give UI time to initialize
            time.sleep(5)

        # Determine recording duration
        duration = end_time - start_time

        # Prompt user to position window for recording
        print("Please ensure the UI window is visible and positioned as desired.")
        print("Press Enter to start recording the window for", duration, "seconds...")
        input()

        print(f"Recording UI window for {duration} seconds...")

        if sys.platform == 'darwin':  # macOS
            # Use ffmpeg with avfoundation to record a selected window
            record_cmd = [
                "ffmpeg",
                "-f", "avfoundation",
                "-capture_cursor", "1",  # Include cursor in recording
                "-i", "1:none",  # Screen input, no audio
                "-t", str(duration),
                "-r", "30",
                "-filter:v", "crop=iw:ih:0:0",  # User will need to select the window
                "-preset", "ultrafast",
                "-y",
                str(output_path)
            ]

            print("When ffmpeg starts, please select the UI window.")

            subprocess.run(record_cmd, check=True)
        else:  # Linux or other platforms
            # Other platforms may have different ways to capture specific windows
            print("Window-specific recording not implemented for this platform.")
            print("Falling back to full screen recording.")

            record_cmd = [
                "ffmpeg",
                "-f", "x11grab",
                "-i", ":0.0",
                "-t", str(duration),
                "-r", "30",
                "-preset", "ultrafast",
                "-y",
                str(output_path)
            ]

            subprocess.run(record_cmd, check=True)

        print(f"Recording complete. Stopping processes...")

        # Add title metadata if requested
        if title:
            temp_output = output_path.with_suffix('.temp.mp4')
            output_path.rename(temp_output)

            try:
                (
                    ffmpeg
                    .input(str(temp_output))
                    .output(str(output_path), metadata=f"title={title}")
                    .overwrite_output()
                    .run(quiet=True)
                )
                temp_output.unlink()
            except ffmpeg.Error as e:
                print(f"Error adding metadata: {e}")
                if temp_output.exists():
                    temp_output.rename(output_path)

        print(f"Clip saved to {output_path}")

    except KeyboardInterrupt:
        print("Operation cancelled by user")
    except Exception as e:
        print(f"Error creating clip: {e}")
    finally:
        # Clean up processes
        for process, name in [(ui_process, "UI"), (replay_process, "Replay")]:
            if process and process.poll() is None:
                print(f"Terminating {name} process...")
                process.send_signal(signal.SIGINT)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    print(f"Force killing {name} process...")
                    process.kill()

def main():
    parser = argparse.ArgumentParser(description="Create video clips from openpilot drives")
    parser.add_argument("segment", help="Segment in format: route/segment--hash/start:end")
    parser.add_argument("--title", help="Title metadata for the video clip")
    parser.add_argument("--bitrate", default=DEFAULT_BITRATE, help="Video bitrate (default: 8M)")
    args = parser.parse_args()

    create_clip(args.segment, args.title, args.bitrate)

if __name__ == "__main__":
    main()
