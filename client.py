import asyncio
import ssl
import json
import getpass

HOST = '192.168.1.133'  # IP сервера
PORT = 4444
SERVER_CERT = 'server.crt'

async def send_json(writer, obj):
    writer.write((json.dumps(obj) + '\n').encode())
    await writer.drain()

async def recv_loop(reader):
    while True:
        try:
            data = await reader.readline()
            if not data:
                print("Disconnected from server")
                break
            msg = json.loads(data.decode())
            if msg.get('type') == 'message':
                print(msg.get('message'))
            elif msg.get('type') == 'error':
                print("Error:", msg.get('message'))
            elif msg.get('type') == 'success':
                print("Success:", msg.get('message'))
        except Exception as e:
            print("Recv error:", e)
            break

async def input_loop(writer, token):
    while True:
        line = await asyncio.to_thread(input)
        if line.strip() == "":
            continue
        await send_json(writer, {"type": "message", "token": token, "message": line})

async def main():
    ssl_context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    ssl_context.load_verify_locations(cafile=SERVER_CERT)

    reader, writer = await asyncio.open_connection(HOST, PORT, ssl=ssl_context)

    # --- Регистрация ---
    cmd = input("Enter command (!register username password or login): ")
    if cmd.startswith("!register"):
        try:
            _, new_user, new_pass = cmd.split()
        except ValueError:
            print("Usage: !register <username> <password>")
            writer.close()
            await writer.wait_closed()
            return
        await send_json(writer, {"type": "create_user", "username": new_user, "password": new_pass})
        data = await reader.readline()
        resp = json.loads(data.decode())
        print(resp)
        writer.close()
        await writer.wait_closed()
        return

    # --- Логин ---
    username = input("Username: ")
    password = getpass.getpass("Password: ")
    await send_json(writer, {"type": "auth", "username": username, "password": password})
    data = await reader.readline()
    resp = json.loads(data.decode())
    if resp.get("type") != "auth_ok":
        print("Authentication failed:", resp.get("message"))
        writer.close()
        await writer.wait_closed()
        return

    print("Logged in successfully!")
    token = resp.get("token")

    # Запускаем асинхронные задачи: приём сообщений и ввод
    asyncio.create_task(recv_loop(reader))
    await input_loop(writer, token)

asyncio.run(main())
