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
import tempfile
from pathlib import Path
from typing import Tuple, Optional

import ffmpeg

# Define constants
DEFAULT_BITRATE = "8M"
DEFAULT_DURATION = 60  # seconds
UI_WIDTH = 2160  # Default width for comma3
UI_HEIGHT = 1080  # Default height for comma3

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
        return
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
    ffmpeg_process = None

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

        # Set environment variables for UI to run in offscreen mode
        env = os.environ.copy()
        env["REPLAY"] = "1"
        env["QT_QPA_PLATFORM"] = "offscreen"  # Run in offscreen mode

        # Create a temporary file for framebuffer (for communication)
        framebuffer = tempfile.NamedTemporaryFile(delete=False, suffix='.raw')
        framebuffer_path = framebuffer.name
        framebuffer.close()  # Close but don't delete

        # Set environment variable for the framebuffer output
        env["UI_FRAMEBUFFER"] = framebuffer_path

        # Start UI in offscreen mode with framebuffer output
        ui_cmd = [str(ui_binary)]
        print(f"Starting UI in offscreen mode with: {' '.join(ui_cmd)}")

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

        # Set up ffmpeg to read from the framebuffer
        print(f"Setting up ffmpeg to record for {duration} seconds...")

        # Start ffmpeg to read from the framebuffer and encode to video
        ffmpeg_cmd = [
            "ffmpeg",
            "-f", "rawvideo",
            "-pix_fmt", "rgb24",
            "-s", f"{UI_WIDTH}x{UI_HEIGHT}",
            "-r", "30",  # Frame rate
            "-i", framebuffer_path,  # Input from framebuffer
            "-t", str(duration),
            "-c:v", "libx264",
            "-preset", "ultrafast",
            "-pix_fmt", "yuv420p",  # Compatible with most players
            "-y",  # Overwrite output
            str(output_path)
        ]

        print(f"Starting ffmpeg capture: {' '.join(ffmpeg_cmd)}")

        ffmpeg_process = subprocess.Popen(
            ffmpeg_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )

        # Wait for the specified duration
        print(f"Recording for {duration} seconds...")
        time.sleep(duration)

        # Clean up processes
        print("Recording complete. Stopping processes...")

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
        for process, name in [(ffmpeg_process, "FFmpeg"), (ui_process, "UI"), (replay_process, "Replay")]:
            if process and process.poll() is None:
                print(f"Terminating {name} process...")
                process.send_signal(signal.SIGINT)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    print(f"Force killing {name} process...")
                    process.kill()

        # Clean up temporary file
        try:
            if 'framebuffer_path' in locals() and os.path.exists(framebuffer_path):
                os.unlink(framebuffer_path)
        except Exception as e:
            print(f"Error cleaning up temporary file: {e}")

def main():
    parser = argparse.ArgumentParser(description="Create video clips from openpilot drives")
    parser.add_argument("segment", help="Segment in format: route/segment--hash/start:end")
    parser.add_argument("--title", help="Title metadata for the video clip")
    parser.add_argument("--bitrate", default=DEFAULT_BITRATE, help="Video bitrate (default: 8M)")
    args = parser.parse_args()

    create_clip(args.segment, args.title, args.bitrate)

if __name__ == "__main__":
    main()
