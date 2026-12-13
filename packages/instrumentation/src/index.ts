import { Server as HttpServer, type IncomingMessage, type ServerResponse } from "node:http";
import { Server as HttpsServer } from "node:https";

export type Dispatch = (req: IncomingMessage, res: ServerResponse, next: () => unknown) => void;

export function patchServers(dispatch: Dispatch) {
  const restores = [HttpServer.prototype, HttpsServer.prototype].map((proto) => {
    const original = proto.emit;
    const own = Object.hasOwn(proto, "emit");
    const emit = function (this: HttpServer, event: string | symbol, ...args: unknown[]) {
      const next = () => Reflect.apply(original, this, [event, ...args]) as boolean;
      if (event !== "request") return next();
      // EventEmitter.emit discards listener promises, so it cannot catch asynchronous policy blocks.
      const listeners = this.rawListeners("request");
      dispatch(args[0] as IncomingMessage, args[1] as ServerResponse, () => {
        if (listeners.length === 1) return Reflect.apply(listeners[0]!, this, args);
        const promises: Promise<unknown>[] = [];
        for (const listener of listeners) {
          const result: unknown = Reflect.apply(listener, this, args);
          if (result instanceof Promise) promises.push(result);
        }
        if (promises.length) return Promise.all(promises);
      });
      return true;
    };
    proto.emit = emit;
    return () => {
      if (proto.emit !== emit) return;
      if (own) proto.emit = original;
      else Reflect.deleteProperty(proto, "emit");
    };
  });
  return () => {
    for (const undo of restores.reverse()) undo();
  };
}

export function inspectJson(req: IncomingMessage, limit: number, done: (keys?: string[]) => void) {
  if (
    !/^application\/(?:[\w.+-]+\+)?json(?:\s*;|$)/i.test(req.headers["content-type"] ?? "") ||
    (!req.headers["transfer-encoding"] && !Number(req.headers["content-length"])) ||
    req.headers["content-encoding"] ||
    Number(req.headers["content-length"]) > limit ||
    req.readableLength ||
    req.complete ||
    !limit
  )
    return done();
  const emit = req.emit;
  const push = req.push;
  let size = 0;
  const chunks: Buffer[] = [];
  function finish(keys?: string[]) {
    req.push = push;
    req.emit = emit;
    done(keys);
  }

  // Keep bytes in IncomingMessage's own buffer. Defer backpressure only up to the inspection limit.
  req.push = function (chunk: unknown, encoding?: BufferEncoding) {
    if (chunk === null) {
      let keys: string[] | undefined;
      try {
        const body: unknown = JSON.parse(Buffer.concat(chunks, size).toString());
        if (body && typeof body === "object" && !Array.isArray(body)) keys = Object.keys(body);
      } catch {}
      finish(keys);
      return push.call(this, null);
    }
    const accepted = push.call(this, chunk, encoding);
    if (Buffer.isBuffer(chunk)) size += chunk.length;
    if (!Buffer.isBuffer(chunk) || size > limit) {
      finish();
      return accepted;
    }
    chunks.push(chunk);
    return true;
  };
  // The host must be able to attach its aborted listener before EventEmitter snapshots listeners.
  req.emit = (event: string | symbol, ...args: unknown[]) => {
    if (event === "aborted") {
      finish();
      return Reflect.apply(req.emit, req, [event, ...args]) as boolean;
    }
    return Reflect.apply(emit, req, [event, ...args]) as boolean;
  };
}

export function wireSize(chunk: unknown, encoding?: unknown) {
  if (typeof chunk === "string")
    return Buffer.byteLength(
      chunk,
      typeof encoding === "string" && Buffer.isEncoding(encoding) ? encoding : "utf8",
    );
  return ArrayBuffer.isView(chunk) ? chunk.byteLength : 0;
}
export function trackResponseSize(res: ServerResponse) {
  const write = res.write;
  const end = res.end;
  let bytes = 0;
  res.write = function (this: ServerResponse, ...args: unknown[]) {
    bytes += wireSize(args[0], args[1]);
    return Reflect.apply(write, this, args) as boolean;
  };
  res.end = function (this: ServerResponse, ...args: unknown[]) {
    bytes += wireSize(args[0], args[1]);
    return Reflect.apply(end, this, args) as typeof res;
  };
  return () => bytes;
}
