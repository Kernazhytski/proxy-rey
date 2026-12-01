package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/common/process"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

const messagePrefix = "@proxyrey:"

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: ProxyRey.Core.exe run|check|test|inspect")
		os.Exit(2)
	}
	mode := os.Args[1]
	input := bufio.NewReaderSize(os.Stdin, 2<<20)
	line, err := input.ReadSlice('\n')
	if err != nil {
		fmt.Fprintln(os.Stderr, "не удалось прочитать настройки")
		os.Exit(2)
	}
	var s settings
	if err = json.Unmarshal(line, &s); err == nil {
		err = run(mode, input, s)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(mode string, input io.Reader, s settings) error {
	if mode == "inspect" {
		for _, p := range s.Profiles {
			if p.ID != s.TestProxy {
				continue
			}
			out, err := p.outbound()
			if err != nil {
				return err
			}
			raw, _, err := s.configuration("test", true)
			if err != nil {
				return err
			}
			instance, err := newBox(include.Context(service.ContextWithDefaultRegistry(context.Background())), raw)
			if err != nil {
				return fmt.Errorf("движок не принял параметры сервера: %w", err)
			}
			_ = instance.Close()
			// Only return the fields the UI is permitted to display.
			return send("profile", object{"Host": out["server"], "Port": out["server_port"], "Type": out["type"]})
		}
		return errors.New("сервер не найден")
	}
	if mode != "run" && mode != "check" && mode != "test" {
		return errors.New("неизвестный режим")
	}
	ipv6 := mode == "test" || !windowsIPv6Disabled()
	raw, rules, err := s.configuration(mode, ipv6)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	ctx = include.Context(service.ContextWithDefaultRegistry(ctx))
	if mode == "run" {
		release, err := acquireSession()
		if err != nil {
			return err
		}
		defer release()
		go func() {
			_, _ = io.Copy(io.Discard, input)
			cancel()
		}()
	}
	if mode != "test" {
		traceName := ""
		if mode == "run" {
			traceName = "ProxyRey-Process-Trace"
		}
		searcher, err := newRoutingSearcher(rules, traceName)
		if err != nil {
			return err
		}
		defer searcher.Close()
		service.MustRegister[process.Searcher](ctx, searcher)
	}
	instance, err := newBox(ctx, raw)
	if err != nil {
		return fmt.Errorf("не удалось подготовить движок: %w", err)
	}
	defer instance.Close()
	if mode == "check" {
		return send("checked", nil)
	}
	if s.KillSwitch {
		release, err := openGuardLease(0)
		if err != nil {
			return err
		}
		defer release()
	}
	if err := instance.Start(); err != nil {
		return fmt.Errorf("не удалось запустить движок: %w", err)
	}
	if mode == "test" {
		out, ok := instance.Outbound().Outbound(proxyTag(s.TestProxy))
		if !ok {
			return errors.New("сервер не найден")
		}
		address, elapsed, err := probe(ctx, out.DialContext)
		if err != nil {
			return fmt.Errorf("проверочный HTTPS-запрос: %w", err)
		}
		return send("tested", object{"IP": address, "Milliseconds": elapsed.Milliseconds()})
	}
	if s.KillSwitch {
		tunnel, err := net.InterfaceByName("ProxyRey")
		if err != nil {
			return err
		}
		release, err := openGuardLease(tunnel.Index)
		if err != nil {
			return err
		}
		defer release()
	}
	if err := send("ready", object{"IPv6": ipv6}); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

func newBox(ctx context.Context, raw object) (*box.Box, error) {
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var opt option.Options
	if err := opt.UnmarshalJSONContext(ctx, data); err != nil {
		return nil, fmt.Errorf("ошибка параметров движка: %w", err)
	}
	return box.New(box.Options{Options: opt, Context: ctx})
}

func probe(ctx context.Context, dial func(context.Context, string, M.Socksaddr) (net.Conn, error)) (string, time.Duration, error) {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dial(ctx, network, M.ParseSocksaddr(address))
		},
		DisableKeepAlives: true,
	}
	client := &http.Client{Transport: transport, Timeout: 12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://1.1.1.1/cdn-cgi/trace", nil)
	if err != nil {
		return "", 0, err
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	lines := bufio.NewScanner(io.LimitReader(resp.Body, 8192))
	for lines.Scan() {
		if value, ok := strings.CutPrefix(lines.Text(), "ip="); ok && net.ParseIP(value) != nil {
			return value, time.Since(start), nil
		}
	}
	return "", 0, errors.New("в ответе нет внешнего IP")
}

func send(event string, data object) error {
	payload, err := json.Marshal(data)
	if err == nil {
		_, err = fmt.Fprintln(os.Stdout, messagePrefix+event+" "+string(payload))
	}
	return err
}
