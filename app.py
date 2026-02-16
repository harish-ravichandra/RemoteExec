"""
RemoteExec - Web-based SSH Command Executor

A lightweight, open-source web interface for executing commands on remote
servers via SSH. Supports normal and root execution modes, persistent
connections, command history, and a fully configurable dark-themed UI.
"""

import os
import json
import logging
from logging.handlers import RotatingFileHandler
import paramiko
from datetime import timedelta, datetime, timezone
import socket
import time
import re

from flask import (
    Flask, request, render_template_string, session,
    redirect, url_for, jsonify
)

# =============================================================================
# Configuration
# =============================================================================
CONFIG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'config.json')

DEFAULT_CONFIG = {
    'session_timeout_minutes': 30,
    'ssh_connect_timeout': 10,
    'command_timeout': 60,
    'default_ssh_port': 22,
    'max_history': 50,
}


def load_config():
    try:
        with open(CONFIG_FILE, 'r') as f:
            saved = json.load(f)
            merged = {**DEFAULT_CONFIG, **saved}
            return merged
    except (FileNotFoundError, json.JSONDecodeError):
        return DEFAULT_CONFIG.copy()


def save_config(cfg):
    with open(CONFIG_FILE, 'w') as f:
        json.dump(cfg, f, indent=2)


config = load_config()

# =============================================================================
# Logging
# =============================================================================
log_formatter = logging.Formatter('%(asctime)s [%(levelname)s] %(message)s')
file_handler = RotatingFileHandler('remoteexec.log', maxBytes=500_000, backupCount=3)
file_handler.setFormatter(log_formatter)
file_handler.setLevel(logging.INFO)
console_handler = logging.StreamHandler()
console_handler.setFormatter(log_formatter)
console_handler.setLevel(logging.INFO)

logger = logging.getLogger('remoteexec')
logger.setLevel(logging.INFO)
logger.addHandler(file_handler)
logger.addHandler(console_handler)

# =============================================================================
# Flask App
# =============================================================================
app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('REMOTEEXEC_SECRET_KEY', os.urandom(24))
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=config['session_timeout_minutes'])

# =============================================================================
# SSH Connection Pool
# =============================================================================
ssh_pool = {}  # conn_id -> paramiko.SSHClient


def get_or_create_ssh(conn_id, host, port, username, password):
    """Get an existing SSH connection or create a new one."""
    client = ssh_pool.get(conn_id)
    if client:
        transport = client.get_transport()
        if transport and transport.is_active():
            logger.info(f"Reusing SSH connection {conn_id}")
            return client
        logger.info(f"SSH connection {conn_id} is stale, reconnecting")

    logger.info(f"Connecting to {host}:{port} as {username}")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        hostname=host,
        port=int(port),
        username=username,
        password=password,
        timeout=config['ssh_connect_timeout']
    )
    ssh_pool[conn_id] = client
    logger.info(f"SSH connection {conn_id} established")
    return client


def close_ssh(conn_id):
    """Close and remove an SSH connection from the pool."""
    client = ssh_pool.pop(conn_id, None)
    if client:
        try:
            client.close()
        except Exception:
            pass
        logger.info(f"SSH connection {conn_id} closed")


# =============================================================================
# Command Execution Helpers
# =============================================================================
ANSI_ESCAPE = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
INTERACTIVE_CMDS = {
    'top': 'top -b -n 1',
    'htop': 'htop -n 1',
    'ping': None,  # handled specially
    'watch': None,
}


def sanitize_command(command, is_root_mode):
    """Handle interactive commands to prevent hanging."""
    stripped = command.strip()
    base_cmd = stripped.split()[0].lower() if stripped else ''

    if base_cmd == 'top':
        if is_root_mode:
            return None, f"Interactive command '{base_cmd}' is not supported in Root Mode. Use Normal Mode instead."
        return 'top -b -n 1', None
    elif base_cmd == 'htop':
        if is_root_mode:
            return None, f"Interactive command '{base_cmd}' is not supported in Root Mode. Use Normal Mode instead."
        return stripped, None
    elif base_cmd == 'ping' and '-c' not in stripped:
        modified = f"{stripped} -c 4"
        return modified, None

    return stripped, None


def exec_normal(ssh_client, command):
    """Execute a command in normal (non-root) mode."""
    cmd, err = sanitize_command(command, is_root_mode=False)
    if err:
        return err

    logger.info(f"Normal exec: {cmd}")
    stdin, stdout, stderr = ssh_client.exec_command(cmd)
    raw_out = stdout.read().decode('utf-8', errors='ignore').strip()
    raw_err = stderr.read().decode('utf-8', errors='ignore').strip()

    if raw_err:
        return f"STDERR:\n{raw_err}\n\nSTDOUT:\n{raw_out}" if raw_out else f"STDERR:\n{raw_err}"
    return raw_out if raw_out else "Command executed successfully (no output)."


def exec_as_root(ssh_client, command, root_password):
    """Execute a command as root using su - in an isolated shell."""
    cmd, err = sanitize_command(command, is_root_mode=True)
    if err:
        return err

    logger.info(f"Root exec: {cmd}")
    timeout = config['command_timeout']
    channel = ssh_client.invoke_shell()
    channel.settimeout(timeout)

    def expect(chan, prompts, wait_timeout=None):
        if wait_timeout is None:
            wait_timeout = timeout
        if isinstance(prompts, str):
            prompts = [prompts]
        output = ""
        start = time.time()
        while time.time() - start < wait_timeout:
            if chan.recv_ready():
                data = chan.recv(4096).decode('utf-8', 'ignore')
                output += data
            if any(p in output for p in prompts):
                time.sleep(0.2)
                if chan.recv_ready():
                    output += chan.recv(4096).decode('utf-8', 'ignore')
                return output
            if chan.exit_status_ready():
                return output
            time.sleep(0.1)
        raise socket.timeout(f"Timed out waiting for {prompts}")

    try:
        # Wait for initial prompt
        expect(channel, ['$', '>', '#'], wait_timeout=10)

        # Escalate to root
        channel.send('su -\n')
        expect(channel, ['Password:'], wait_timeout=10)
        channel.send(root_password + '\n')

        su_output = expect(channel, ['#', 'su: '], wait_timeout=10)
        if 'Authentication failure' in su_output or 'incorrect password' in su_output:
            channel.close()
            return "Root authentication failed. Check your root password."

        # Execute with unique marker
        marker = f"__END_{os.urandom(8).hex()}__"
        full_cmd = f"stdbuf -o0 {cmd}; echo '{marker}'\n"
        channel.send(full_cmd)

        # Read until marker
        buffer = ""
        start = time.time()
        while time.time() - start < timeout:
            if channel.recv_ready():
                buffer += channel.recv(4096).decode('utf-8', 'ignore')
                if marker in buffer:
                    break
            time.sleep(0.1)

        # Clean up
        channel.send('exit\nexit\n')
        channel.close()

        # Parse output
        content = buffer.split(marker)[0]
        first_nl = content.find('\n')
        if first_nl != -1:
            content = content[first_nl + 1:]

        content = ANSI_ESCAPE.sub('', content)

        # Remove trailing prompt line
        lines = content.splitlines()
        if lines and lines[-1].strip().endswith(('#', '$', '>')):
            content = '\n'.join(lines[:-1])

        result = content.strip()
        return result if result else "Command executed successfully (no output)."

    except socket.timeout as e:
        try:
            channel.close()
        except Exception:
            pass
        return f"Command timed out: {e}"
    except Exception as e:
        try:
            channel.close()
        except Exception:
            pass
        return f"Root execution error: {e}"


# =============================================================================
# HTML Template
# =============================================================================
HTML_TEMPLATE = r"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>RemoteExec</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500&family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>
        body { font-family: 'Inter', sans-serif; }
        .mono { font-family: 'JetBrains Mono', monospace; }
        .output-panel {
            min-height: 200px;
            max-height: 500px;
            white-space: pre-wrap;
            word-wrap: break-word;
            overflow: auto;
            resize: vertical;
        }
        .toggle-track { transition: background-color 0.2s; }
        .toggle-track.active { background-color: #6366f1; }
        .toggle-knob { transition: transform 0.2s; }
        .toggle-knob.active { transform: translateX(20px); }
    </style>
</head>
<body class="bg-gray-950 min-h-screen text-gray-300">
    <!-- Navbar -->
    <nav class="bg-gray-900 border-b border-gray-800">
        <div class="max-w-5xl mx-auto px-6 py-4 flex justify-between items-center">
            <div class="flex items-center space-x-3">
                <svg class="w-6 h-6 text-indigo-400" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M8 9l3 3-3 3m5 0h3M5 20h14a2 2 0 002-2V6a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z"/>
                </svg>
                <h1 class="text-xl font-bold text-white">RemoteExec</h1>
                <span class="text-xs bg-indigo-600/30 text-indigo-300 px-2 py-0.5 rounded-full">SSH</span>
            </div>
            <button onclick="openSettings()" class="text-gray-400 hover:text-white transition p-2 rounded-lg hover:bg-gray-800" title="Settings">
                <svg class="w-5 h-5" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.066 2.573c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.573 1.066c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.066-2.573c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z"/>
                    <path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/>
                </svg>
            </button>
        </div>
    </nav>

    <main class="max-w-5xl mx-auto px-6 py-8 space-y-6">
        <!-- Session notification -->
        {% if session_expiry_utc %}
        <div id="session-bar" class="flex items-center justify-between p-3 rounded-lg bg-emerald-900/30 border border-emerald-700/50 text-sm">
            <div class="flex items-center space-x-2">
                <span class="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span>
                <span class="text-emerald-300">Connected to <strong>{{ session.get('server_ip', '?') }}:{{ session.get('ssh_port', 22) }}</strong> as <strong>{{ session.get('username', '?') }}</strong></span>
            </div>
            <span class="text-emerald-400 font-mono text-xs" id="session-timer"></span>
        </div>
        {% endif %}

        <!-- Connection & Command Form -->
        <div class="bg-gray-900 rounded-xl border border-gray-800 p-6">
            <form method="POST" action="/" id="exec-form">
                <!-- Connection Details -->
                <div class="grid grid-cols-1 md:grid-cols-4 gap-4 mb-5">
                    <div class="md:col-span-2">
                        <label class="block text-xs font-medium text-gray-400 mb-1.5 uppercase tracking-wider">Host</label>
                        <input type="text" name="server_ip" required
                               class="w-full px-3 py-2.5 bg-gray-950 border border-gray-700 rounded-lg text-white placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-indigo-500/50 focus:border-indigo-500"
                               placeholder="192.168.1.100" value="{{ session.get('server_ip', '') }}">
                    </div>
                    <div>
                        <label class="block text-xs font-medium text-gray-400 mb-1.5 uppercase tracking-wider">Port</label>
                        <input type="number" name="ssh_port"
                               class="w-full px-3 py-2.5 bg-gray-950 border border-gray-700 rounded-lg text-white placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-indigo-500/50 focus:border-indigo-500"
                               placeholder="22" value="{{ session.get('ssh_port', config.default_ssh_port) }}">
                    </div>
                    <div>
                        <label class="block text-xs font-medium text-gray-400 mb-1.5 uppercase tracking-wider">Username</label>
                        <input type="text" name="username" required
                               class="w-full px-3 py-2.5 bg-gray-950 border border-gray-700 rounded-lg text-white placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-indigo-500/50 focus:border-indigo-500"
                               placeholder="your-username" value="{{ session.get('username', '') }}">
                    </div>
                </div>

                <div class="grid grid-cols-1 md:grid-cols-2 gap-4 mb-5">
                    <div>
                        <label class="block text-xs font-medium text-gray-400 mb-1.5 uppercase tracking-wider">Password</label>
                        <input type="password" name="password"
                               class="w-full px-3 py-2.5 bg-gray-950 border border-gray-700 rounded-lg text-white placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-indigo-500/50 focus:border-indigo-500"
                               placeholder="Required for new connection">
                    </div>
                    <div>
                        <label class="block text-xs font-medium text-gray-400 mb-1.5 uppercase tracking-wider">Root Password <span class="text-gray-600 normal-case">(for root mode)</span></label>
                        <input type="password" name="root_password"
                               class="w-full px-3 py-2.5 bg-gray-950 border border-gray-700 rounded-lg text-white placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-indigo-500/50 focus:border-indigo-500"
                               placeholder="Enter once per session">
                    </div>
                </div>

                <!-- Command Input -->
                <div class="mb-5">
                    <div class="flex items-center justify-between mb-1.5">
                        <label class="block text-xs font-medium text-gray-400 uppercase tracking-wider">Command</label>
                        <button type="button" onclick="toggleRootMode()" class="flex items-center space-x-2 group">
                            <span class="text-xs font-medium text-gray-400 group-hover:text-gray-300">Root Mode</span>
                            <div id="toggle-track" class="toggle-track w-11 h-6 rounded-full bg-gray-700 relative cursor-pointer">
                                <div id="toggle-knob" class="toggle-knob w-5 h-5 rounded-full bg-white shadow absolute top-0.5 left-0.5"></div>
                            </div>
                            <input type="hidden" name="execute_as_root" id="root-mode-input" value="">
                        </button>
                    </div>
                    <input type="text" name="command" id="command-input" required autocomplete="off"
                           class="w-full px-4 py-3 bg-gray-950 border border-gray-700 rounded-lg text-white mono text-sm placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-indigo-500/50 focus:border-indigo-500"
                           placeholder="whoami">
                </div>

                <!-- Actions -->
                <div class="flex flex-wrap gap-3">
                    <button type="submit" class="px-6 py-2.5 bg-indigo-600 hover:bg-indigo-500 text-white font-semibold rounded-lg transition flex items-center space-x-2">
                        <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M14.752 11.168l-3.197-2.132A1 1 0 0010 9.87v4.263a1 1 0 001.555.832l3.197-2.132a1 1 0 000-1.664z"/><path stroke-linecap="round" stroke-linejoin="round" d="M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>
                        <span>Execute</span>
                    </button>
                    <a href="/" class="px-6 py-2.5 bg-gray-800 hover:bg-gray-700 text-gray-300 font-medium rounded-lg transition">Clear Output</a>
                    <a href="/logout" class="px-6 py-2.5 bg-red-600/20 hover:bg-red-600/40 text-red-400 font-medium rounded-lg transition border border-red-600/30">Disconnect</a>
                </div>
            </form>
        </div>

        <!-- Output Panel -->
        {% if output is not none %}
        <div class="bg-gray-900 rounded-xl border border-gray-800">
            <div class="flex items-center justify-between px-6 py-3 border-b border-gray-800">
                <h2 class="text-sm font-semibold text-white uppercase tracking-wider">Output</h2>
                <button onclick="copyOutput()" id="copy-btn" class="flex items-center space-x-1.5 text-xs text-gray-400 hover:text-white transition px-3 py-1.5 rounded-md hover:bg-gray-800">
                    <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"/></svg>
                    <span>Copy</span>
                </button>
            </div>
            <pre id="output-content" class="output-panel mono text-sm p-6 text-green-400 bg-black/30">{{ output }}</pre>
        </div>
        {% endif %}

        <!-- Command History -->
        {% if history %}
        <div class="bg-gray-900 rounded-xl border border-gray-800">
            <div class="flex items-center justify-between px-6 py-3 border-b border-gray-800">
                <h2 class="text-sm font-semibold text-white uppercase tracking-wider">History</h2>
                <a href="/clear_history" class="text-xs text-gray-500 hover:text-gray-300 transition">Clear</a>
            </div>
            <div class="divide-y divide-gray-800/50 max-h-64 overflow-y-auto">
                {% for entry in history %}
                <div class="flex items-center justify-between px-6 py-2.5 hover:bg-gray-800/30 cursor-pointer group" onclick="replayCommand('{{ entry.command | e }}')">
                    <div class="flex items-center space-x-3 min-w-0">
                        {% if entry.root %}
                        <span class="text-[10px] font-bold text-red-400 bg-red-400/10 px-1.5 py-0.5 rounded shrink-0">ROOT</span>
                        {% else %}
                        <span class="text-[10px] font-bold text-gray-500 bg-gray-500/10 px-1.5 py-0.5 rounded shrink-0">USER</span>
                        {% endif %}
                        <code class="mono text-sm text-gray-300 truncate group-hover:text-white transition">{{ entry.command }}</code>
                    </div>
                    <span class="text-xs text-gray-600 shrink-0 ml-4">{{ entry.time }}</span>
                </div>
                {% endfor %}
            </div>
        </div>
        {% endif %}
    </main>

    <!-- Settings Modal -->
    <div id="settings-modal" class="hidden fixed inset-0 z-50 flex items-center justify-center">
        <div class="absolute inset-0 bg-black/60 backdrop-blur-sm" onclick="closeSettings()"></div>
        <div class="relative bg-gray-900 border border-gray-700 rounded-2xl shadow-2xl w-full max-w-md mx-4 p-6">
            <div class="flex items-center justify-between mb-6">
                <h3 class="text-lg font-bold text-white">Settings</h3>
                <button onclick="closeSettings()" class="text-gray-400 hover:text-white">
                    <svg class="w-5 h-5" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12"/></svg>
                </button>
            </div>
            <form id="settings-form">
                <div class="space-y-4">
                    <div>
                        <label class="block text-xs font-medium text-gray-400 mb-1.5 uppercase tracking-wider">Session Timeout (minutes)</label>
                        <input type="number" name="session_timeout_minutes" min="1" max="1440"
                               class="w-full px-3 py-2.5 bg-gray-950 border border-gray-700 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-indigo-500/50"
                               value="{{ config.session_timeout_minutes }}">
                    </div>
                    <div>
                        <label class="block text-xs font-medium text-gray-400 mb-1.5 uppercase tracking-wider">SSH Connect Timeout (seconds)</label>
                        <input type="number" name="ssh_connect_timeout" min="1" max="120"
                               class="w-full px-3 py-2.5 bg-gray-950 border border-gray-700 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-indigo-500/50"
                               value="{{ config.ssh_connect_timeout }}">
                    </div>
                    <div>
                        <label class="block text-xs font-medium text-gray-400 mb-1.5 uppercase tracking-wider">Command Timeout (seconds)</label>
                        <input type="number" name="command_timeout" min="5" max="600"
                               class="w-full px-3 py-2.5 bg-gray-950 border border-gray-700 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-indigo-500/50"
                               value="{{ config.command_timeout }}">
                    </div>
                    <div>
                        <label class="block text-xs font-medium text-gray-400 mb-1.5 uppercase tracking-wider">Default SSH Port</label>
                        <input type="number" name="default_ssh_port" min="1" max="65535"
                               class="w-full px-3 py-2.5 bg-gray-950 border border-gray-700 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-indigo-500/50"
                               value="{{ config.default_ssh_port }}">
                    </div>
                    <div>
                        <label class="block text-xs font-medium text-gray-400 mb-1.5 uppercase tracking-wider">Max History Entries</label>
                        <input type="number" name="max_history" min="5" max="500"
                               class="w-full px-3 py-2.5 bg-gray-950 border border-gray-700 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-indigo-500/50"
                               value="{{ config.max_history }}">
                    </div>
                </div>
                <div class="flex space-x-3 mt-6">
                    <button type="button" onclick="saveSettings()" class="flex-1 px-4 py-2.5 bg-indigo-600 hover:bg-indigo-500 text-white font-semibold rounded-lg transition">Save</button>
                    <button type="button" onclick="closeSettings()" class="flex-1 px-4 py-2.5 bg-gray-800 hover:bg-gray-700 text-gray-300 font-medium rounded-lg transition">Cancel</button>
                </div>
            </form>
            <div id="settings-msg" class="hidden mt-3 text-center text-sm text-emerald-400"></div>
        </div>
    </div>

    <script>
        // --- Root Mode Toggle ---
        let rootModeActive = {{ 'true' if session.get('execute_as_root') else 'false' }};

        function updateToggleUI() {
            const track = document.getElementById('toggle-track');
            const knob = document.getElementById('toggle-knob');
            const input = document.getElementById('root-mode-input');
            if (rootModeActive) {
                track.classList.add('active');
                knob.classList.add('active');
                input.value = 'on';
            } else {
                track.classList.remove('active');
                knob.classList.remove('active');
                input.value = '';
            }
        }

        function toggleRootMode() {
            rootModeActive = !rootModeActive;
            updateToggleUI();
        }
        updateToggleUI();

        // --- Session Timer ---
        const sessionExpiryUtc = '{{ session_expiry_utc or "" }}';
        if (sessionExpiryUtc) {
            const expiryMs = new Date(sessionExpiryUtc.replace(' ', 'T') + 'Z').getTime();
            const timerEl = document.getElementById('session-timer');
            const barEl = document.getElementById('session-bar');
            setInterval(() => {
                const remaining = expiryMs - Date.now();
                if (remaining < 0) {
                    if (barEl) {
                        barEl.className = barEl.className.replace(/emerald/g, 'red');
                        barEl.querySelector('span:first-child').classList.remove('animate-pulse');
                    }
                    if (timerEl) timerEl.textContent = 'Expired - redirecting...';
                    setTimeout(() => window.location.href = '/logout', 1500);
                    return;
                }
                const m = Math.floor(remaining / 60000);
                const s = Math.floor((remaining % 60000) / 1000);
                if (timerEl) timerEl.textContent = `${m}m ${s.toString().padStart(2, '0')}s`;
            }, 1000);
        }

        // --- Copy Output ---
        function copyOutput() {
            const text = document.getElementById('output-content')?.textContent;
            if (!text) return;
            navigator.clipboard.writeText(text).then(() => {
                const btn = document.getElementById('copy-btn');
                const orig = btn.innerHTML;
                btn.innerHTML = '<svg class="w-4 h-4 text-emerald-400" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/></svg><span class="text-emerald-400">Copied!</span>';
                setTimeout(() => { btn.innerHTML = orig; }, 2000);
            });
        }

        // --- Command History Replay ---
        function replayCommand(cmd) {
            document.getElementById('command-input').value = cmd;
            document.getElementById('command-input').focus();
        }

        // --- Settings Modal ---
        function openSettings() {
            document.getElementById('settings-modal').classList.remove('hidden');
        }
        function closeSettings() {
            document.getElementById('settings-modal').classList.add('hidden');
            document.getElementById('settings-msg').classList.add('hidden');
        }
        async function saveSettings() {
            const form = document.getElementById('settings-form');
            const data = {};
            new FormData(form).forEach((v, k) => { data[k] = parseInt(v) || v; });
            const res = await fetch('/settings', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(data)
            });
            const result = await res.json();
            const msg = document.getElementById('settings-msg');
            msg.textContent = result.status === 'ok' ? 'Settings saved! Reload to apply timeout changes.' : 'Error saving settings.';
            msg.classList.remove('hidden');
        }

        // --- Focus command input on load ---
        document.addEventListener('DOMContentLoaded', () => {
            const cmdInput = document.getElementById('command-input');
            if (cmdInput && !{{ 'true' if output is not none else 'false' }}) {
                cmdInput.focus();
            }
        });
    </script>
</body>
</html>
"""


# =============================================================================
# Routes
# =============================================================================
@app.route('/', methods=['GET', 'POST'])
def index():
    output = None
    session_expiry_utc = None

    # Check session validity
    if 'created_utc' in session:
        try:
            created = datetime.fromisoformat(session['created_utc'])
            expiry = created + app.config['PERMANENT_SESSION_LIFETIME']
            if datetime.now(timezone.utc) < expiry:
                session_expiry_utc = expiry.strftime("%Y-%m-%d %H:%M:%S")
            else:
                conn_id = session.get('conn_id')
                if conn_id:
                    close_ssh(conn_id)
                session.clear()
        except (ValueError, TypeError):
            session.clear()

    if request.method == 'POST':
        server_ip = request.form.get('server_ip', '').strip() or session.get('server_ip')
        ssh_port = request.form.get('ssh_port', '').strip() or session.get('ssh_port', str(config['default_ssh_port']))
        username = request.form.get('username', '').strip() or session.get('username')
        password = request.form.get('password', '').strip() or session.get('password')
        root_password = request.form.get('root_password', '').strip() or session.get('root_password')
        command = request.form.get('command', '').strip()
        execute_as_root = request.form.get('execute_as_root') == 'on'

        # Persist root mode state and root password in session
        session['execute_as_root'] = execute_as_root
        if request.form.get('root_password', '').strip():
            session['root_password'] = root_password

        if not all([server_ip, username, command]):
            output = "Error: Host, Username, and Command are required."
        elif not password and 'conn_id' not in session:
            output = "Error: Password is required for a new connection."
        elif execute_as_root and not root_password:
            output = "Error: Root password is required for Root Mode. Enter it once per session."
        else:
            try:
                # Get or create SSH connection
                conn_id = session.get('conn_id')
                if not conn_id:
                    conn_id = os.urandom(16).hex()
                    session['conn_id'] = conn_id
                    session['created_utc'] = datetime.now(timezone.utc).isoformat()

                ssh_client = get_or_create_ssh(conn_id, server_ip, ssh_port, username, password)

                # Store connection details in session
                session['server_ip'] = server_ip
                session['ssh_port'] = ssh_port
                session['username'] = username
                if password:
                    session['password'] = password
                session.permanent = True

                # Update expiry display
                created = datetime.fromisoformat(session['created_utc'])
                expiry = created + app.config['PERMANENT_SESSION_LIFETIME']
                session_expiry_utc = expiry.strftime("%Y-%m-%d %H:%M:%S")

                # Execute command
                if execute_as_root:
                    output = exec_as_root(ssh_client, command, root_password)
                else:
                    output = exec_normal(ssh_client, command)

                # Add to history
                history = session.get('history', [])
                history.insert(0, {
                    'command': command,
                    'root': execute_as_root,
                    'time': datetime.now(timezone.utc).strftime("%H:%M:%S"),
                })
                session['history'] = history[:config['max_history']]

            except paramiko.AuthenticationException:
                logger.error("SSH authentication failed")
                conn_id = session.get('conn_id')
                if conn_id:
                    close_ssh(conn_id)
                session.clear()
                output = "Authentication failed. Check your credentials."
            except Exception as e:
                logger.error(f"Unexpected error: {e}", exc_info=True)
                output = f"Connection error: {e}"

    return render_template_string(
        HTML_TEMPLATE,
        output=output,
        session_expiry_utc=session_expiry_utc,
        history=session.get('history', []),
        config=config,
    )


@app.route('/logout')
def logout():
    conn_id = session.get('conn_id')
    if conn_id:
        close_ssh(conn_id)
    session.clear()
    logger.info("User disconnected")
    return redirect(url_for('index'))


@app.route('/clear_history')
def clear_history():
    session.pop('history', None)
    return redirect(url_for('index'))


@app.route('/settings', methods=['GET', 'POST'])
def settings():
    global config
    if request.method == 'POST':
        data = request.get_json()
        if not data:
            return jsonify({'status': 'error', 'message': 'No data'}), 400

        for key in DEFAULT_CONFIG:
            if key in data:
                config[key] = int(data[key])

        save_config(config)

        # Update Flask session lifetime
        app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=config['session_timeout_minutes'])

        logger.info(f"Settings updated: {config}")
        return jsonify({'status': 'ok'})

    return jsonify(config)


# =============================================================================
# Entry Point
# =============================================================================
if __name__ == '__main__':
    host = os.environ.get('REMOTEEXEC_HOST', '0.0.0.0')
    port = int(os.environ.get('REMOTEEXEC_PORT', '5000'))

    logger.info(f"Starting RemoteExec on {host}:{port}")
    logger.info(f"Session timeout: {config['session_timeout_minutes']} minutes")

    app.run(debug=True, host=host, port=port)
