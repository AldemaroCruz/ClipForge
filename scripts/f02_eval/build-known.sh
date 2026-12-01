set -eu
# FFmpeg 7.1.5-0+deb13u1, libx264 core 164 r3108 31e19f9.
# Bind the source at /input/steel.webm and a disposable output at /media.
/usr/bin/ffmpeg -hide_banner -loglevel error -nostdin -ss 22 -i /input/steel.webm -t 26 -vf fps=25 -c:v libx264 -threads 1 -c:a aac -ac 1 -ar 16000 -movflags +faststart /media/bridge.mp4
sh /eval/build-cases.sh
sh /eval/second-cases.sh
