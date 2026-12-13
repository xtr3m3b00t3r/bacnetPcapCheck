Source demo/tapes/setup.tape
Output docs/demo/duplicate-device-id.mp4
Output demo/gifs/duplicate-device-id.gif

Type "baccheck demo/captures/duplicate-device-id.pcap"
Enter
Sleep 3s
Type "echo exit code: $?"
Enter
Sleep 3s
Type "show-report demo/captures/duplicate-device-id.baccheck.html"
Enter
Wait+Screen /Designed by/
Sleep 4s
