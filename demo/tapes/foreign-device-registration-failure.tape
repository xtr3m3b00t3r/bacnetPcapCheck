Source demo/tapes/setup.tape
Output docs/demo/foreign-device-registration-failure.mp4
Output demo/gifs/foreign-device-registration-failure.gif

Type "baccheck demo/captures/foreign-device-registration-failure.pcap"
Enter
Sleep 3s
Type "echo exit code: $?"
Enter
Sleep 3s
Type "show-report demo/captures/foreign-device-registration-failure.baccheck.html"
Enter
Wait+Screen /Designed by/
Sleep 4s
