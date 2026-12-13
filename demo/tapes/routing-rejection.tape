Source demo/tapes/setup.tape
Output docs/demo/routing-rejection.mp4
Output demo/gifs/routing-rejection.gif

Type "baccheck demo/captures/routing-rejection.pcap"
Enter
Sleep 3s
Type "echo exit code: $?"
Enter
Sleep 3s
Type "show-report demo/captures/routing-rejection.baccheck.html"
Enter
Wait+Screen /Designed by/
Sleep 4s
