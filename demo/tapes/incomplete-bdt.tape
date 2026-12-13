Source demo/tapes/setup.tape
Output docs/demo/incomplete-bdt.mp4
Output demo/gifs/incomplete-bdt.gif

Type "baccheck demo/captures/incomplete-bdt.pcap"
Enter
Sleep 3s
Type "echo exit code: $?"
Enter
Sleep 3s
Type "show-report demo/captures/incomplete-bdt.baccheck.html"
Enter
Wait+Screen /Designed by/
Sleep 4s
