Source demo/tapes/setup.tape
Output docs/demo/hero.mp4
Output demo/gifs/hero.gif

Type "baccheck demo/captures/hero.pcap"
Enter
Sleep 3s
Type "echo exit code: $?"
Enter
Sleep 3s
Type "show-report demo/captures/hero.baccheck.html"
Enter
Wait+Screen /Designed by/
Sleep 4s
