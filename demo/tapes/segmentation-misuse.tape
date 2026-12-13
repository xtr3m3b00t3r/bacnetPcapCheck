Source demo/tapes/setup.tape
Output docs/demo/segmentation-misuse.mp4
Output demo/gifs/segmentation-misuse.gif

Type "baccheck demo/captures/segmentation-misuse.pcap"
Enter
Sleep 3s
Type "echo exit code: $?"
Enter
Sleep 3s
Type "show-report demo/captures/segmentation-misuse.baccheck.html"
Enter
Wait+Screen /Designed by/
Sleep 4s
