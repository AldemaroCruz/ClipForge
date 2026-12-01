"""Create the normalized holdout without changing the source recording."""
import argparse
from fractions import Fraction
from pathlib import Path
import wave

import av
import numpy as np

FPS = 25
RATE = 16_000


def normalize(source, destination, samples_out):
    with av.open(str(source)) as container:
        audio = container.streams.audio[0]
        video = container.streams.video[0]
        origin = min(float(stream.start_time * stream.time_base) for stream in (audio, video))
        print(f"Source origin {origin:.4f}, video {video.average_rate}, audio {audio.rate}")
    length = 37 * FPS
    reference = np.zeros(length * RATE // FPS, dtype=np.int16)
    with av.open(str(source)) as container:
        sampler = av.AudioResampler(format="s16", layout="mono", rate=RATE)
        for frame in container.decode(audio=0):
            for converted in sampler.resample(frame):
                begin = round((float(converted.pts * converted.time_base) - origin) * RATE)
                values = converted.to_ndarray().ravel()
                left, right = max(begin, 0), min(begin + len(values), len(reference))
                if left < right:
                    reference[left:right] = values[left-begin:right-begin]

    with av.open(str(source)) as container, av.open(str(destination), "w") as output:
        picture = output.add_stream("libx264", rate=FPS)
        picture.width, picture.height, picture.pix_fmt = 640, 360, "yuv420p"
        picture.options = {"crf": "18", "preset": "medium", "threads": "1"}
        sound = output.add_stream("aac", rate=RATE)
        sound.layout, sound.bit_rate = "mono", 64_000

        index, previous = 0, None
        for frame in container.decode(video=0):
            timestamp = frame.pts * frame.time_base - origin
            for _ in range(index, min(length, round(timestamp * FPS))):
                rendered = (previous if previous is not None else frame).reformat(640, 360, "yuv420p")
                rendered.pts, rendered.time_base = index, Fraction(1, FPS)
                output.mux(picture.encode(rendered))
                index += 1
            previous = frame
            if index == length:
                break
        if index != length:
            raise ValueError("Source video is shorter than the declared 37 s holdout")
        output.mux(picture.encode(None))
        for start in range(0, len(reference), 1024):
            chunk = np.array([reference[start:start + 1024]])
            frame = av.AudioFrame.from_ndarray(chunk, format="s16", layout="mono")
            frame.sample_rate, frame.pts, frame.time_base = RATE, start, Fraction(1, RATE)
            output.mux(sound.encode(frame))
        output.mux(sound.encode(None))

    if samples_out:
        with wave.open(str(samples_out), "wb") as wav:
            wav.setparams((1, 2, RATE, 0, "NONE", "not compressed"))
            wav.writeframes(reference.astype("<i2").tobytes())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--samples-out", type=Path)
    args = parser.parse_args()
    normalize(args.source, args.destination, args.samples_out)
