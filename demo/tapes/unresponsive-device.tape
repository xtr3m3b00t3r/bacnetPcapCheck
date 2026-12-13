Source demo/tapes/setup.tape
Output docs/demo/unresponsive-device.mp4
Output demo/gifs/unresponsive-device.gif

Type "baccheck demo/captures/unresponsive-device.pcap"
Enter
Sleep 3s
Type "echo exit code: $?"
Enter
Sleep 3s
Type "show-report demo/captures/unresponsive-device.baccheck.html"
Enter
Wait+Screen /Designed by/
Sleep 4s
