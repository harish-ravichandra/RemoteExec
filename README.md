# RemoteExec

A lightweight, web-based SSH command executor. Connect to remote servers and execute commands through a clean, modern browser interface.

## Features

- **SSH Command Execution** — Connect to any server via SSH and run commands from your browser
- **Normal & Root Mode** — Execute as a regular user or escalate to root via `su -` with a toggle switch
- **Persistent Connections** — SSH connections are reused within a session for faster command execution
- **Command History** — Track executed commands with timestamps; click any entry to replay
- **Session Management** — Auto-expiring sessions with a live countdown timer
- **Copy Output** — One-click copy of command output to clipboard
- **Fully Configurable** — All settings (timeouts, SSH port, history size) adjustable via the UI settings panel
- **Dark Theme** — Modern, terminal-inspired dark interface built with Tailwind CSS
- **Interactive Command Handling** — Commands like `top` and `ping` are automatically adapted to prevent hanging

## Quick Start

### Prerequisites

- Python 3.8+
- pip

### Installation

```bash
# Clone or download
cd remote-exec

# Install dependencies
pip install -r requirements.txt

# Run
python app.py
```

Open **http://localhost:5000** in your browser.

### Docker (optional)

```dockerfile
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
EXPOSE 5000
CMD ["python", "app.py"]
```

```bash
docker build -t remoteexec .
docker run -p 5000:5000 remoteexec
```

## Configuration

Settings can be changed via the UI (gear icon) or environment variables:

| Setting | Env Variable | Default | Description |
|---------|-------------|---------|-------------|
| Listen Host | `REMOTEEXEC_HOST` | `0.0.0.0` | Server bind address |
| Listen Port | `REMOTEEXEC_PORT` | `5000` | Server port |
| Secret Key | `REMOTEEXEC_SECRET_KEY` | Auto-generated | Flask session secret |
| Session Timeout | Via UI | 30 min | Auto-disconnect after inactivity |
| SSH Connect Timeout | Via UI | 10 sec | SSH connection timeout |
| Command Timeout | Via UI | 60 sec | Max command execution time |
| Default SSH Port | Via UI | 22 | Default port for new connections |
| Max History | Via UI | 50 | Number of history entries to keep |

Settings changed via the UI are persisted in `config.json`.

## Usage

1. Enter the **Host**, **Port**, **Username**, and **Password** of your target server
2. Type a command and click **Execute**
3. To run commands as root, enter the **Root Password** and toggle **Root Mode** on
4. View output in the terminal panel below — click **Copy** to copy to clipboard
5. Click any command in the **History** section to quickly re-run it
6. Click **Disconnect** when done to close the SSH session

## How Root Mode Works

When Root Mode is enabled, RemoteExec:
1. Opens an interactive shell channel via SSH
2. Runs `su -` and authenticates with the provided root password
3. Executes your command with a unique marker for output boundary detection
4. Strips ANSI codes and shell artifacts for clean output
5. Closes the shell channel after each command (isolated execution)

## Security Notes

- This tool is designed for **internal/private network use**
- No credentials are hardcoded — everything is entered by the user
- Session data (including cached passwords) is stored in Flask's signed session cookie
- SSH connections use Paramiko with `AutoAddPolicy` for host keys
- Consider running behind a reverse proxy (nginx) with HTTPS in production
- Add authentication middleware if exposing beyond localhost

## License

MIT — see [LICENSE](LICENSE)
