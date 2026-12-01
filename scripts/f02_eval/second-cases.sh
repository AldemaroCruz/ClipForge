ffmpeg=/usr/bin/ffmpeg
$ffmpeg -hide_banner -loglevel error -nostdin -ss 15.88 -i /media/bridge.mp4 -ss 9.56 -i /media/bridge.mp4 -t 2.16 -filter_complex_threads 1 -filter_complex '[0:v]crop=288:286:0:0,setsar=1[a];[1:v]crop=352:286:288:0,setsar=1[b];[a][b]hstack[v];[0:a][1:a]amix=inputs=2:normalize=1[m]' -map '[v]' -map '[m]' -c:v libx264 -threads 1 -c:a aac -ar 16000 /media/overlap-second.mp4
$ffmpeg -hide_banner -loglevel error -nostdin -ss 9.56 -i /media/bridge.mp4 -ss 15.88 -i /media/bridge.mp4 -t 2.16 -map 0:v -map 1:a -c:v libx264 -threads 1 -c:a aac -ar 16000 /media/dub-second.mp4
