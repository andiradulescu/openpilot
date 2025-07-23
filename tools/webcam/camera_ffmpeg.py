import av
import platform
import subprocess
import numpy as np

class Camera:
  def __init__(self, cam_type_state, stream_type, camera_id):
    try:
      camera_id = int(camera_id)
    except ValueError: # allow strings, ex: /dev/video0
      pass
    self.cam_type_state = cam_type_state
    self.stream_type = stream_type
    self.cur_frame_id = 0

    self.src = camera_id
    self.fps = 30
    self.resolution = (1280, 720) #(1920, 1080)
    self.W = self.resolution[0]
    self.H = self.resolution[1]
    self.pipe = self._open_ffmpeg()
    self.frame_shape = (self.resolution[1], self.resolution[0], 3)
    self.frame_size = np.prod(self.frame_shape)

    # Print FFmpeg configuration
    print("FFmpeg Configuration:")
    print(f"  Resolution: {self.W}x{self.H}")
    print(f"  Frame Rate: {self.fps} FPS")
    print(f"  Platform: {platform.system()}")

    # self.wait_for_cam()

  def _open_ffmpeg(self):
    os_name = platform.system()
    if os_name == "Darwin":  # macOS
      input_format = "avfoundation"
      video_device = f"{self.src}:none"
    elif os_name == "Linux":
      input_format = "v4l2"
      video_device = f"{self.src}"
    elif os_name == "Windows":
      input_format = "dshow"
      video_device = f"video={self.src}"
    else:
      raise ValueError("Unsupported OS")

    # Build command with optional hardware acceleration
    command = ['ffmpeg']

    # Hardware acceleration can cause issues with webcam input, so disable for now
    # Future enhancement: add as optional parameter
    # if os_name == "Darwin":  # macOS - VideoToolbox
    #     command.extend(['-hwaccel', 'videotoolbox'])
    # elif os_name == "Linux":  # Linux - try VAAPI, fallback to software
    #     command.extend(['-hwaccel', 'vaapi'])
    # Windows would use '-hwaccel', 'dxva2' or '-hwaccel', 'd3d11va'

    command.extend([
        '-f', input_format,
        '-r', str(self.fps),
        '-video_size', f'{self.resolution[0]}x{self.resolution[1]}',
        '-i', video_device,
        '-vcodec', 'rawvideo',  # Decode the MJPEG stream to raw video
        '-pix_fmt', 'nv12',
        '-vsync', '2',
        '-f', 'image2pipe', '-'
    ])

    if os_name == "Linux":
      # Find the position after '-f' and input_format to insert input_format
      f_index = command.index('-f')
      command.insert(f_index + 2, "-input_format")
      command.insert(f_index + 3, "mjpeg")
    print(' '.join(command))

    # try:
    return subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=10**8)
    # except Exception as e:
    #     # If hardware acceleration fails, fallback to software decoding
    #     if '-hwaccel' in command:
    #         print(f"Hardware acceleration failed: {e}, falling back to software decoding")
    #         # Remove hardware acceleration flags
    #         hwaccel_idx = command.index('-hwaccel')
    #         command.pop(hwaccel_idx)  # Remove '-hwaccel'
    #         command.pop(hwaccel_idx)  # Remove the acceleration type
    #         return subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=10**8)
    #     else:
    #         raise e

  @classmethod
  def bgr2nv12(self, bgr):
      frame = av.VideoFrame.from_ndarray(bgr, format='bgr24')
      return frame.reformat(format='nv12').to_ndarray()

  def read_frames(self):
    while True:
      raw_image = self.pipe.stdout.read(self.frame_size)
      if len(raw_image) != self.frame_size:
        print('End of stream or incomplete frame')
        break
      frame = np.frombuffer(raw_image, dtype=np.uint8).reshape(self.frame_shape)
      yield frame.tobytes()
      # yuv = Camera.bgr2nv12(frame)
      # yield yuv.data.tobytes()

  def release(self):
    self.pipe.terminate()

  def wait_for_cam(self):
    # Test if we can read a frame successfully
    try:
      frame_gen = self.read_frames()
      frame = next(frame_gen)
      return frame is not None
    except StopIteration:
      return False
