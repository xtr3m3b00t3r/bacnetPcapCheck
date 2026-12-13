Source demo/tapes/setup.tape
Output docs/demo/broadcast-storm.mp4
Output demo/gifs/broadcast-storm.gif

Type "baccheck demo/captures/broadcast-storm.pcap"
Enter
Sleep 3s
Type "echo exit code: $?"
Enter
Sleep 3s
Type "show-report demo/captures/broadcast-storm.baccheck.html"
Enter
Wait+Screen /Designed by/
Sleep 4s
