# VHS tape for dotenv-vet terminal demo
# Render with: vhs assets/demo.tape

Output assets/demo.gif

Set Shell "bash"
Set FontFamily "Ubuntu Mono"
Set FontSize 14
Set Width 1180
Set Height 640
Set Padding 22
Set Margin 16
Set MarginFill "#0B111E"
Set BorderRadius 10
Set WindowBar Colorful
Set Theme "TokyoNight"
Set TypingSpeed 32ms
Set Framerate 24

# Hidden setup: put freshly built binary on PATH and set clean prompt
Hide
Type 'export PATH="/tmp:$PATH"'
Enter
Type 'export PS1="\[\e[1;32m\]❯\[\e[0m\] "'
Enter
Type "clear"
Enter
Sleep 400ms
Show

# 1. Schema validation on broken-app
Sleep 400ms
Type "dotenv-vet check examples/broken-app/.env"
Enter
Sleep 3.5s

# 2. Multi-language code usage scan (catches REDIS_URLL typo & unused vars)
Type "clear"
Enter
Sleep 250ms
Type "dotenv-vet scan examples/broken-app"
Enter
Sleep 3.5s

# 3. Secret leak detection (strictly redacted output)
Type "clear"
Enter
Sleep 250ms
Type "dotenv-vet secrets examples/broken-app"
Enter
Sleep 3.5s

# 4. Clean pass on valid app
Type "clear"
Enter
Sleep 250ms
Type "dotenv-vet check examples/clean-app/.env"
Enter
Sleep 3s
