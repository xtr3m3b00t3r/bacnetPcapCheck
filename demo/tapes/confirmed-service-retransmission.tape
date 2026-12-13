Source demo/tapes/setup.tape
Output docs/demo/confirmed-service-retransmission.mp4
Output demo/gifs/confirmed-service-retransmission.gif

Type "baccheck demo/captures/confirmed-service-retransmission.pcap"
Enter
Sleep 3s
Type "echo exit code: $?"
Enter
Sleep 3s
Type "show-report demo/captures/confirmed-service-retransmission.baccheck.html"
Enter
Wait+Screen /Designed by/
Sleep 4s
