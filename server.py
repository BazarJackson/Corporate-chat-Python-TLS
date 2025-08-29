import asyncio
import json
import ssl
import bcrypt
import secrets
import time
import logging

HOST = '0.0.0.0'
PORT = 4444
CERTFILE = 'server.crt'
KEYFILE = 'server.key'
USERS_FILE = 'users.json'
MAX_CLIENTS = 50
RATE_LIMIT = 5  # сообщений
RATE_INTERVAL = 5  # секунд
MAX_LOGIN_ATTEMPTS = 5
BLOCK_TIME = 300  # секунд

logging.basicConfig(filename="chat.log", level=logging.INFO, format='%(asctime)s %(message)s')

sessions = {}       # username -> token
clients = {}        # token -> writer
message_times = {}  # token -> [timestamps]
login_attempts = {} # ip -> (count, last_attempt_time)

# --- Пользователи ---
def load_users():
    try:
        with open(USERS_FILE, 'r') as f:
            return json.load(f)
    except FileNotFoundError:
        return {}

def save_users(users):
    with open(USERS_FILE, 'w') as f:
        json.dump(users, f)

def create_user(username, password):
    users = load_users()
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode(), salt).decode()
    users[username] = hashed
    save_users(users)

def verify_user(username, password):
    users = load_users()
    hashed = users.get(username)
    if not hashed:
        return False
    return bcrypt.checkpw(password.encode(), hashed.encode())

# --- Rate limiting ---
def can_send(token):
    now = time.time()
    times = message_times.get(token, [])
    times = [t for t in times if now - t < RATE_INTERVAL]
    if len(times) >= RATE_LIMIT:
        return False
    times.append(now)
    message_times[token] = times
    return True

# --- Brute-force защита ---
def can_attempt(ip):
    count, last = login_attempts.get(ip, (0, 0))
    now = time.time()
    if count >= MAX_LOGIN_ATTEMPTS and now - last < BLOCK_TIME:
        return False
    if now - last > BLOCK_TIME:
        login_attempts[ip] = (0, now)
    return True

def record_attempt(ip):
    count, _ = login_attempts.get(ip, (0, 0))
    login_attempts[ip] = (count + 1, time.time())

# --- JSON ---
async def send_json(writer, obj):
    data = (json.dumps(obj) + '\n').encode()
    writer.write(data)
    await writer.drain()

async def broadcast(sender_token, message):
    for token, writer in clients.items():
        if token != sender_token:
            await send_json(writer, {"type": "message", "message": message})

# --- Клиент ---
async def handle_client(reader, writer):
    addr = writer.get_extra_info('peername')
    ip = addr[0]
    logging.info(f"Connection from {addr}")

    try:
        data = await reader.readline()
        msg = json.loads(data.decode())

        # --- Создание нового пользователя ---
        if msg.get('type') == 'create_user':
            new_username = msg.get('username')
            new_password = msg.get('password')
            if new_username in load_users():
                await send_json(writer, {"type": "error", "message": "User exists"})
            else:
                create_user(new_username, new_password)
                await send_json(writer, {"type": "success", "message": "User created"})
            writer.close()
            await writer.wait_closed()
            return

        # --- Аутентификация ---
        if msg.get('type') != 'auth':
            await send_json(writer, {"type": "error", "message": "No auth"})
            writer.close()
            await writer.wait_closed()
            return

        if not can_attempt(ip):
            await send_json(writer, {"type": "error", "message": "Too many attempts, try later"})
            writer.close()
            await writer.wait_closed()
            return

        username = msg.get('username')
        password = msg.get('password')

        if not verify_user(username, password):
            record_attempt(ip)
            await send_json(writer, {"type": "error", "message": "Invalid credentials"})
            writer.close()
            await writer.wait_closed()
            return

        token = secrets.token_hex(16)
        sessions[username] = token
        clients[token] = writer
        await send_json(writer, {"type": "auth_ok", "token": token})
        logging.info(f"{username} logged in with token {token}")

        # --- Основной цикл ---
        while True:
            data = await reader.readline()
            if not data:
                break
            try:
                msg = json.loads(data.decode())
            except json.JSONDecodeError:
                continue
            if msg.get('type') == 'message':
                if not can_send(token):
                    await send_json(writer, {"type": "error", "message": "Rate limit exceeded"})
                    continue
                message = f"{username}: {msg.get('message')}"
                logging.info(message)
                await broadcast(token, message)
    except Exception as e:
        logging.error(f"Error: {e}")
    finally:
        writer.close()
        await writer.wait_closed()
        clients.pop(token, None)
        logging.info(f"{username} disconnected")

# --- Main ---
async def main():
    ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_context.load_cert_chain(certfile=CERTFILE, keyfile=KEYFILE)
    ssl_context.set_ciphers("ECDHE+AESGCM")

    server = await asyncio.start_server(handle_client, HOST, PORT, ssl=ssl_context)
    logging.info(f"Server running on {HOST}:{PORT}")
    async with server:
        await server.serve_forever()

if __name__ == '__main__':
    asyncio.run(main())
