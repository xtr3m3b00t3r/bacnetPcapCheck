Source demo/tapes/setup.tape
Output docs/demo/duplicate-bbmd.mp4
Output demo/gifs/duplicate-bbmd.gif

Type "baccheck demo/captures/duplicate-bbmd.pcap"
Enter
Sleep 3s
Type "echo exit code: $?"
Enter
Sleep 3s
Type "show-report demo/captures/duplicate-bbmd.baccheck.html"
Enter
Wait+Screen /Designed by/
Sleep 4s
