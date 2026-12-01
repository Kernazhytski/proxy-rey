package main

import (
	"encoding/base64"
	"errors"
	"net/url"
	"strconv"
	"strings"
)

func (p profile) outbound() (object, error) {
	var out object
	var err error
	if p.Link != "" {
		out, err = parseLink(strings.TrimSpace(p.Link))
		if err != nil {
			return nil, err
		}
	} else {
		out, err = standardProxy(p.Type, strings.Trim(strings.TrimSpace(p.Host), "[]"), p.Port, p.Username, p.Password)
		if err != nil {
			return nil, err
		}
	}
	out["tag"] = proxyTag(p.ID)
	return out, nil
}

func standardProxy(kind, host string, port int, username, password string) (object, error) {
	if !validHost(host) || port < 1 || port > 65535 {
		return nil, errors.New("проверьте адрес и порт")
	}
	proxy := object{"type": kind, "server": host, "server_port": port}
	switch kind {
	case "socks5", "socks":
		proxy["type"] = "socks"
		proxy["version"] = "5"
	case "http":
	case "https":
		proxy["type"] = "http"
		proxy["tls"] = object{"enabled": true}
	default:
		return nil, errors.New("неизвестный тип прокси")
	}
	if username == "" && password != "" {
		return nil, errors.New("для пароля также нужно имя пользователя")
	}
	if username != "" {
		proxy["username"] = username
		proxy["password"] = password
	}
	return proxy, nil
}

func parseLink(link string) (object, error) {
	if strings.HasPrefix(strings.ToLower(link), "ss://") {
		link = unpackShadowsocks(link)
	}
	u, err := url.Parse(link)
	if err != nil || u.Host == "" || !validHost(u.Hostname()) {
		return nil, errors.New("не удалось прочитать адрес из ссылки")
	}
	kind := strings.ToLower(u.Scheme)
	q := u.Query()
	port, err := strconv.Atoi(u.Port())
	if u.Port() == "" {
		port = map[string]int{"socks": 1080, "socks5": 1080, "http": 8080, "https": 8443, "trojan": 443}[kind]
		err = nil
	}
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("укажите корректный порт в ссылке")
	}
	var username, password string
	if u.User != nil {
		username = u.User.Username()
		password, _ = u.User.Password()
	}
	if kind == "socks" || kind == "socks5" || kind == "http" || kind == "https" {
		return standardProxy(kind, u.Hostname(), port, username, password)
	}

	out := object{"type": kind, "server": u.Hostname(), "server_port": port}
	switch kind {
	case "ss":
		if q.Get("plugin") != "" {
			return nil, errors.New("ссылки Shadowsocks с плагином пока не поддерживаются")
		}
		if password == "" {
			data, err := decodeBase64(username)
			if err != nil {
				return nil, errors.New("проверьте ключ Shadowsocks")
			}
			username, password, _ = strings.Cut(data, ":")
		}
		if username == "" || password == "" {
			return nil, errors.New("в ссылке Shadowsocks нет метода шифрования или ключа")
		}
		out["type"], out["method"], out["password"] = "shadowsocks", username, password
		return out, nil
	case "vless":
		if username == "" {
			return nil, errors.New("в ссылке VLESS отсутствует UUID")
		}
		if encryption := q.Get("encryption"); encryption != "" && encryption != "none" {
			return nil, errors.New("в ссылке VLESS указан неподдерживаемый тип шифрования")
		}
		out["uuid"] = username
		if flow := q.Get("flow"); flow != "" {
			out["flow"] = flow
		}
	case "trojan":
		if username == "" {
			return nil, errors.New("в ссылке Trojan отсутствует пароль")
		}
		out["password"] = username
	default:
		return nil, errors.New("поддерживаются ссылки SOCKS5, HTTP(S), VLESS, Trojan и Shadowsocks")
	}
	security := q.Get("security")
	if security == "" && kind == "trojan" {
		security = "tls"
	}
	if security == "tls" || security == "reality" {
		tls := object{"enabled": true}
		if sni := q.Get("sni"); sni != "" {
			tls["server_name"] = sni
		}
		if alpn := q.Get("alpn"); alpn != "" {
			tls["alpn"] = strings.Split(alpn, ",")
		}
		fingerprint := q.Get("fp")
		if security == "reality" {
			if q.Get("pbk") == "" {
				return nil, errors.New("в ссылке REALITY отсутствует публичный ключ")
			}
			tls["reality"] = object{"enabled": true, "public_key": q.Get("pbk"), "short_id": q.Get("sid")}
			if fingerprint == "" {
				fingerprint = "chrome"
			}
		}
		if fingerprint != "" && fingerprint != "none" {
			tls["utls"] = object{"enabled": true, "fingerprint": fingerprint}
		}
		out["tls"] = tls
	} else if security != "" && security != "none" {
		return nil, errors.New("в ссылке указан неподдерживаемый режим защиты")
	}
	switch q.Get("type") {
	case "", "tcp", "raw":
		if header := q.Get("headerType"); header != "" && header != "none" {
			return nil, errors.New("заголовки маскировки TCP пока не поддерживаются")
		}
	case "ws":
		transport := object{"type": "ws", "path": q.Get("path")}
		if host := q.Get("host"); host != "" {
			transport["headers"] = object{"Host": host}
		}
		out["transport"] = transport
	case "grpc":
		out["transport"] = object{"type": "grpc", "service_name": q.Get("serviceName")}
	case "httpupgrade":
		out["transport"] = object{"type": "httpupgrade", "path": q.Get("path"), "host": q.Get("host")}
	default:
		return nil, errors.New("поддерживаются транспорты TCP, WebSocket, gRPC и HTTP Upgrade")
	}
	return out, nil
}

func unpackShadowsocks(link string) string {
	body, fragment, _ := strings.Cut(link[5:], "#")
	if strings.ContainsAny(body, "@?") {
		return link
	}
	decoded, err := decodeBase64(body)
	if err != nil {
		return link
	}
	at := strings.LastIndexByte(decoded, '@')
	method, password, ok := strings.Cut(decoded[:max(at, 0)], ":")
	if !ok {
		return link
	}
	return "ss://" + url.UserPassword(method, password).String() + decoded[at:] + "#" + fragment
}

func decodeBase64(data string) (string, error) {
	data = strings.TrimRight(data, "=")
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.RawStdEncoding} {
		if value, err := enc.DecodeString(data); err == nil {
			return string(value), nil
		}
	}
	return "", errors.New("invalid base64")
}
