"use strict";

function base64(text) {
  const bytes = new TextEncoder().encode(text);
  return btoa(Array.from(bytes, b => String.fromCharCode(b)).join(""));
}

function makeLink(protocol, server, stream, name, warnings) {
  const { address, port, id, password, method } = server;
  if (typeof address !== "string" || !address || /[\s@/?#\\]/.test(address) ||
      !/^\d+$/.test(port) || +port < 1 || +port > 65535) {
    throw Error("Проверьте адрес и порт сервера.");
  }
  const host = address.includes(":") && !address.startsWith("[") ? "[" + address + "]" : address;
  const endpoint = host + ":" + port;
  const suffix = "#" + encodeURIComponent(name);
  const network = stream.network || "tcp";
  const type = ({ raw: "tcp", splithttp: "xhttp" })[network] || network;
  const security = stream.security || "none";
  if (!["tcp", "ws", "grpc", "xhttp", "httpupgrade"].includes(type))
    throw Error("Транспорт не поддерживается.");
  if (!["none", "tls", "reality"].includes(security))
    throw Error("Неизвестный тип защиты.");
  const tls = stream[security + "Settings"] || {};
  const transport = stream[network + "Settings"] || stream[type + "Settings"] || {};
  const params = { type, security };
  if (stream.finalmask || stream.finalMask) warnings.add("finalmask");
  if (stream.sockopt) warnings.add("sockopt");
  if (server.packetEncoding) warnings.add("packetEncoding");

  if (protocol === "shadowsocks") {
    if (!method || !password) throw Error("Нужны метод шифрования и пароль.");
    if (type !== "tcp" || security !== "none" || transport.header?.type === "http")
      throw Error("Ссылка SS не передаёт настройки этого транспорта.");
    const auth = method.startsWith("2022-")
      ? encodeURIComponent(method) + ":" + encodeURIComponent(password)
      : base64(method + ":" + password).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
    return "ss://" + auth + "@" + endpoint + suffix;
  }

  if (security !== "none") {
    params.sni = tls.serverName;
    params.fp = tls.fingerprint;
    params.alpn = Array.isArray(tls.alpn) ? tls.alpn.join(",") : tls.alpn;
    if (tls.allowInsecure) warnings.add("allowInsecure");
    if (tls.certificates) warnings.add("certificates");
    if (tls.echConfigList) warnings.add("echConfigList");
  }
  if (security === "reality") {
    params.pbk = tls.publicKey || tls.password;
    params.sid = tls.shortId;
    params.spx = tls.spiderX;
    params.pqv = tls.mldsa65Verify;
    if (!params.pbk) throw Error("Для Reality нужен publicKey или password.");
  }
  if (type === "grpc") {
    params.serviceName = transport.serviceName;
    params.authority = transport.authority;
    params.mode = transport.multiMode ? "multi" : "gun";
  } else if (type === "tcp") {
    const header = transport.header;
    if (header?.type === "http") {
      params.headerType = "http";
      params.host = header.request?.headers?.Host;
      params.path = header.request?.path;
    }
  } else {
    params.host = transport.host || transport.headers?.Host || transport.headers?.host;
    params.path = transport.path || "/";
    if (Object.keys(transport.headers || {}).some(k => k.toLowerCase() !== "host"))
      warnings.add("headers");
    if (type === "xhttp") {
      params.mode = transport.mode;
      if (transport.extra) params.extra = JSON.stringify(transport.extra);
    }
  }

  if (protocol === "vmess") {
    if (!id) throw Error("Не указан id для VMess.");
    if (security === "reality") throw Error("VMess не поддерживает Reality.");
    if (params.extra || type === "xhttp") warnings.add("режим и расширения XHTTP в VMess");
    const vm = {
      v: "2", ps: name, add: address, port: String(port), id,
      aid: String(server.alterId || 0), scy: server.security || "auto", net: type,
      type: type === "grpc" ? params.mode : params.headerType || "none",
      host: String(params.authority || params.host || ""),
      path: String(params.serviceName || params.path || ""),
      tls: security === "tls" ? "tls" : "", sni: params.sni || "",
      alpn: params.alpn || "", fp: params.fp || ""
    };
    return "vmess://" + base64(JSON.stringify(vm));
  }
  const auth = protocol === "vless" ? id : password;
  if (typeof auth !== "string" || !auth.trim()) throw Error("Проверьте id или пароль.");
  if (protocol === "vless") params.encryption = server.encryption || "none";
  params.flow = server.flow;
  const query = Object.entries(params)
    .filter(([, value]) => value != null && value !== "")
    .map(([key, value]) => key + "=" + encodeURIComponent(value)).join("&");
  return protocol + "://" + encodeURIComponent(auth) + "@" + endpoint + "?" + query + suffix;
}

function convert(text) {
  const links = [], errors = new Set(), warnings = new Set();
  let data;
  try {
    data = JSON.parse(text.trim());
  } catch {
    return { links, message: "Ошибка JSON. Проверьте кавычки, запятые и скобки." };
  }
  for (const item of Array.isArray(data) ? data : [data]) {
    let config = item;
    let profileName;
    // Throne stores a full Xray configuration as JSON inside a custom profile.
    if (item?.subtype === "xrayfullconfig" && item.config != null) {
      profileName = item.name;
      try {
        config = typeof item.config === "string" ? JSON.parse(item.config.trim()) : item.config;
      } catch {
        errors.add("Ошибка JSON в поле config профиля Throne.");
        continue;
      }
    }
    const entries = config?.outbounds ?? [config];
    if (!Array.isArray(entries)) {
      errors.add("Поле outbounds должно быть массивом.");
      continue;
    }
    for (const out of entries) {
      const protocol = typeof out?.protocol === "string" ? out.protocol.toLowerCase() : "";
      if (!protocol || ["freedom", "blackhole", "dns", "loopback"].includes(protocol)) continue;
      if (!["vless", "trojan", "vmess", "shadowsocks"].includes(protocol)) {
        errors.add("Пропущен неподдерживаемый протокол.");
        continue;
      }
      const settings = out.settings || {};
      const servers = settings.vnext ?? settings.servers ?? [settings];
      if (!Array.isArray(servers)) {
        errors.add("Проверьте массив серверов.");
        continue;
      }
      for (const server of servers) {
        const users = server?.users ?? [{}];
        if (!Array.isArray(users)) {
          errors.add("Проверьте массив users.");
          continue;
        }
        for (const user of users) {
          const name = out.remarks || config.remarks || profileName || out.tag || server?.address || protocol;
          try {
            const url = makeLink(protocol, { ...server, ...user }, out.streamSettings || {}, name, warnings);
            links.push({ protocol, url });
            if (out.mux?.enabled) warnings.add("mux");
            if (out.proxySettings) warnings.add("proxySettings");
          } catch (error) {
            errors.add(error.constructor === Error ? error.message : "Проверьте параметры подключения.");
          }
        }
      }
    }
  }
  if (!links.length && !errors.size) errors.add("В JSON нет подключений VLESS, VMess, Trojan или Shadowsocks.");
  if (warnings.size && links.length) errors.add("В ссылки не перенесены: " + [...warnings].join(", ") + ".");
  return { links, message: [...errors].join(" ") };
}
