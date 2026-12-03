// Test servers bind port 0 and read the OS-assigned port back. Fixed ports
// inside Linux's ephemeral range (32768-60999) can be taken by any outbound
// socket on the runner and flaked CI with EADDRINUSE (bean wj5t).
import { createServer } from "node:http";

/** Listen `server` (default: a bare http.Server) on a free port. */
export async function listenEphemeral(server = createServer()) {
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, () => { server.off("error", reject); resolve(); });
  });
  return server;
}

/** Serve `inner`'s request handlers on the already-listening `front`: for a
 *  service whose URL must name its port before the service exists (the
 *  gate's `resource`). Close `front` when done; `inner` never listens. */
export function serveThrough(front, inner) {
  for (const l of inner.listeners("request")) front.on("request", l);
  return front;
}

/** A gateway `ensureFunnel` stand-in: no tunnel, the origin is the port the
 *  gateway actually bound (start({ port: 0 })). */
export const localOrigin = (host = "127.0.0.1") => async (port) => `http://${host}:${port}`;
