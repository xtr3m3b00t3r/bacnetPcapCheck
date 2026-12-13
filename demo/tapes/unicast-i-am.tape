Source demo/tapes/setup.tape
Output docs/demo/unicast-i-am.mp4
Output demo/gifs/unicast-i-am.gif

Type "baccheck demo/captures/unicast-i-am.pcap"
Enter
Sleep 3s
Type "echo exit code: $?"
Enter
Sleep 3s
Type "show-report demo/captures/unicast-i-am.baccheck.html"
Enter
Wait+Screen /Designed by/
Sleep 4s
