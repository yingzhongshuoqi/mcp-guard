# WardCage 15-second terminal showcase (Charm VHS)
# Record with: vhs docs/demo.tape

Output docs/demo.gif

Require wardcage

Set Shell "bash"
Set FontSize 15
Set Width 1080
Set Height 640
Set Padding 20
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms

Sleep 400ms

# Act 1 (0s - 5s): 3-second read-only audit & shareable redacted card
Type "wardcage scan --card"
Enter
Sleep 4s

# Act 2 (5s - 9s): Transactional, reversible onboarding preview
Type "wardcage setup --dry-run"
Enter
Sleep 4s

# Act 3 (9s - 15s): Offline 3-stage interactive attack defense demo
Type "wardcage demo --lang en"
Enter
Sleep 6s
