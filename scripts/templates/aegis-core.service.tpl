[Unit]
Description=AegisCore Generative LLM Moderation Gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=__REPO_DIR__
Environment=NODE_ENV=production
Environment=PYTHONDONTWRITEBYTECODE=1
__PYTHON_ENV_LINE__
ExecStart=__NODE_BIN__ __CLI_JS__ start --state-dir __STATE_DIR__ --require-frozen-rpm
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=default.target
