ffmpeg=/usr/bin/ffmpeg
$ffmpeg -hide_banner -loglevel error -nostdin -ss 5.56 -i /media/bridge.mp4 -f lavfi -i anullsrc=r=16000:cl=mono -t 2.16 -map 0:v -map 1:a -c:v libx264 -threads 1 -c:a aac -ar 16000 /media/mute.mp4
$ffmpeg -hide_banner -loglevel error -nostdin -ss 5.56 -i /media/bridge.mp4 -ss 9.30 -i /media/bridge.mp4 -t 2.16 -map 0:v -map 1:a -c:v libx264 -threads 1 -c:a aac -ar 16000 /media/dub.mp4
$ffmpeg -hide_banner -loglevel error -nostdin -ss 5.56 -i /media/bridge.mp4 -t 2.16 -vf drawbox=x=0:y=0:w=288:h=286:color=black:t=fill -c:v libx264 -threads 1 -c:a aac -ar 16000 /media/occluded.mp4
$ffmpeg -hide_banner -loglevel error -nostdin -ss 5.56 -i /media/bridge.mp4 -ss 9.30 -i /media/bridge.mp4 -t 2.16 -filter_complex_threads 1 -filter_complex '[0:v]crop=288:286:0:0,setsar=1[a];[1:v]crop=352:286:288:0,setsar=1[b];[a][b]hstack[v];[0:a][1:a]amix=inputs=2:normalize=1[m]' -map '[v]' -map '[m]' -c:v libx264 -threads 1 -c:a aac -ar 16000 /media/overlap.mp4
