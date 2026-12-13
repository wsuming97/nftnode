package node

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"strings"
	"time"

	"nftables-forward/web/internal/nft"
	"nftables-forward/web/internal/store"
)

const (
	DefaultXrayConfigPath = "/usr/local/etc/xray/config.json"
	DefaultXrayClientPath = "/usr/local/etc/xray/reclient.json"
	DefaultSSConfigPath   = "/etc/shadowsocks/config.json"
)

// XraySummary holds typed fields extracted from Xray server config + reclient.json.
type XraySummary struct {
	Port        int
	UUID        string
	Flow        string
	Network     string
	Security    string
	Dest        string
	SNI         string
	ShortID     string
	PublicKey   string
	Fingerprint string
	SpiderX     string
	Address     string
	Link        string
}

type SSSummary struct {
	Port     int
	Method   string
	Password string
}

// ParseXrayConfig extracts fields from Xray server config.json and optional reclient.json.
func ParseXrayConfig(xrayConfigPath, xrayClientPath string) (*XraySummary, error) {
	data, err := os.ReadFile(xrayConfigPath)
	if err != nil {
		return nil, err
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	sum := &XraySummary{}
	if inbounds, ok := cfg["inbounds"].([]any); ok && len(inbounds) > 0 {
		if ib, ok := inbounds[0].(map[string]any); ok {
			if p, ok := ib["port"].(float64); ok {
				sum.Port = int(p)
			}
			if settings, ok := ib["settings"].(map[string]any); ok {
				if clients, ok := settings["clients"].([]any); ok && len(clients) > 0 {
					if cl, ok := clients[0].(map[string]any); ok {
						sum.UUID, _ = cl["id"].(string)
						sum.Flow, _ = cl["flow"].(string)
					}
				}
			}
			if ss, ok := ib["streamSettings"].(map[string]any); ok {
				sum.Network, _ = ss["network"].(string)
				sum.Security, _ = ss["security"].(string)
				if rs, ok := ss["realitySettings"].(map[string]any); ok {
					sum.Dest, _ = rs["dest"].(string)
					if sn, ok := rs["serverNames"].([]any); ok && len(sn) > 0 {
						sum.SNI, _ = sn[0].(string)
					}
					if sids, ok := rs["shortIds"].([]any); ok && len(sids) > 0 {
						sum.ShortID, _ = sids[0].(string)
					}
					sum.PublicKey, _ = rs["publicKey"].(string)
				}
			}
		}
	}

	// Merge client-only fields (publicKey, fingerprint, spiderX, address, link) from reclient.json.
	if xrayClientPath != "" {
		if cdata, err := os.ReadFile(xrayClientPath); err == nil {
			var clientCfg map[string]any
			if json.Unmarshal(cdata, &clientCfg) == nil {
				sum.Link, _ = clientCfg["连接链接"].(string)
				if params, ok := clientCfg["配置参数"].(map[string]any); ok {
					if sum.PublicKey == "" {
						sum.PublicKey, _ = params["公钥"].(string)
					}
					sum.Fingerprint, _ = params["指纹"].(string)
					sum.SpiderX, _ = params["spiderX"].(string)
					sum.Address, _ = params["地址"].(string)
				}
			}
		}
	}
	return sum, nil
}

// ParseSSConfig extracts Shadowsocks fields from config.json.
func ParseSSConfig(ssConfigPath string) (*SSSummary, error) {
	data, err := os.ReadFile(ssConfigPath)
	if err != nil {
		return nil, err
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	sum := &SSSummary{}
	if p, ok := cfg["server_port"].(float64); ok {
		sum.Port = int(p)
	}
	sum.Method, _ = cfg["method"].(string)
	sum.Password, _ = cfg["password"].(string)
	return sum, nil
}

// UpdateXrayClientLink updates reclient.json after server config changes while preserving ALL
// existing fields in reclient.json (e.g., 代理模式, 传输协议, 底层传输, 公钥, 指纹, spiderX),
// properly bracketing IPv6 addresses, and URL-encoding spider_x & query values.
func UpdateXrayClientLink(ctx context.Context, xrayConfigPath, xrayClientPath, fpOverride, spxOverride string, ipProvider *PublicIPCache) error {
	sum, err := ParseXrayConfig(xrayConfigPath, xrayClientPath)
	if err != nil {
		return fmt.Errorf("读取 Xray 配置失败: %w", err)
	}
	if sum.UUID == "" {
		return nil
	}

	// Load existing reclient.json to preserve all script-generated fields.
	clientCfg := make(map[string]any)
	if existingData, err := os.ReadFile(xrayClientPath); err == nil {
		_ = json.Unmarshal(existingData, &clientCfg)
	}
	params, ok := clientCfg["配置参数"].(map[string]any)
	if !ok || params == nil {
		params = make(map[string]any)
	}

	fingerprint := fpOverride
	if fingerprint == "" {
		fingerprint = sum.Fingerprint
	}
	if fingerprint == "" {
		fingerprint = "chrome"
	}
	spiderX := spxOverride
	if spiderX == "" {
		spiderX = sum.SpiderX
	}

	serverIP := sum.Address
	if serverIP == "" && ipProvider != nil {
		serverIP = ipProvider.Get(ctx)
	}
	if serverIP == "" {
		log.Println("[远程配置] 无法获取服务器 IP，跳过更新 reclient.json")
		return nil
	}

	host := serverIP
	if strings.Contains(serverIP, ":") && !strings.HasPrefix(serverIP, "[") {
		host = "[" + serverIP + "]"
	}

	// Build properly escaped VLESS Reality URI.
	q := url.Values{}
	q.Set("encryption", "none")
	if sum.Flow != "" {
		q.Set("flow", sum.Flow)
	}
	q.Set("security", "reality")
	if sum.SNI != "" {
		q.Set("sni", sum.SNI)
	}
	q.Set("fp", fingerprint)
	if sum.PublicKey != "" {
		q.Set("pbk", sum.PublicKey)
	}
	if sum.ShortID != "" {
		q.Set("sid", sum.ShortID)
	}
	if spiderX != "" {
		q.Set("spx", spiderX)
	}
	q.Set("type", "tcp")

	port := sum.Port
	if port <= 0 {
		port = 443
	}
	link := fmt.Sprintf("vless://%s@%s:%d?%s#VLESS-%d",
		url.PathEscape(sum.UUID), host, port, q.Encode(), port)

	// Update in place — preserving 代理模式, 传输协议, 底层传输, etc. from reality.sh!
	params["地址"] = serverIP
	params["端口"] = port
	params["UUID"] = sum.UUID
	params["流控"] = sum.Flow
	params["SNI"] = sum.SNI
	if sum.PublicKey != "" {
		params["公钥"] = sum.PublicKey
	}
	params["Short ID"] = sum.ShortID
	params["shortIds"] = sum.ShortID
	params["指纹"] = fingerprint
	params["spiderX"] = spiderX

	clientCfg["连接链接"] = link
	clientCfg["配置参数"] = params

	newData, err := json.MarshalIndent(clientCfg, "", "  ")
	if err != nil {
		return err
	}
	return store.AtomicWriteFile(xrayClientPath, newData, 0600, true)
}

// BuildSSLink builds a SIP002-compliant ss:// URI with IPv6 brackets and URL-safe Base64 userinfo.
func BuildSSLink(method, password, serverIP string, port int) string {
	userInfo := base64.RawURLEncoding.EncodeToString([]byte(method + ":" + password))
	host := serverIP
	if strings.Contains(serverIP, ":") && !strings.HasPrefix(serverIP, "[") {
		host = "[" + serverIP + "]"
	}
	return fmt.Sprintf("ss://%s@%s:%d#SS-%d", userInfo, host, port, port)
}

// InspectLocalNodes returns status and connection metadata for locally deployed Xray & Shadowsocks.
func InspectLocalNodes(ctx context.Context, runner nft.CommandRunner, ipProvider *PublicIPCache) []map[string]any {
	if runner == nil {
		runner = nft.ExecRunner{}
	}
	nodes := []map[string]any{}

	if sum, err := ParseXrayConfig(DefaultXrayConfigPath, DefaultXrayClientPath); err == nil {
		status := "未运行"
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		if _, err := runner.CombinedOutput(cctx, "systemctl", "is-active", "--quiet", "xray"); err == nil {
			status = "运行中"
		}
		cancel()

		n := map[string]any{
			"type":        "Xray Reality",
			"status":      status,
			"port":        sum.Port,
			"uuid":        sum.UUID,
			"flow":        sum.Flow,
			"network":     sum.Network,
			"security":    sum.Security,
			"dest":        sum.Dest,
			"sni":         sum.SNI,
			"short_id":    sum.ShortID,
			"public_key":  sum.PublicKey,
			"fingerprint": sum.Fingerprint,
			"spider_x":    sum.SpiderX,
			"address":     sum.Address,
			"link":        sum.Link,
		}
		nodes = append(nodes, n)
	}

	if sum, err := ParseSSConfig(DefaultSSConfigPath); err == nil {
		status := "未运行"
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		if _, err := runner.CombinedOutput(cctx, "systemctl", "is-active", "--quiet", "shadowsocks"); err == nil {
			status = "运行中"
		}
		cancel()

		n := map[string]any{
			"type":     "Shadowsocks",
			"status":   status,
			"port":     sum.Port,
			"password": sum.Password,
			"method":   sum.Method,
		}
		if ipProvider != nil {
			if serverIP := ipProvider.Get(ctx); serverIP != "" {
				n["address"] = serverIP
				if sum.Password != "" && sum.Method != "" && sum.Port > 0 {
					n["link"] = BuildSSLink(sum.Method, sum.Password, serverIP, sum.Port)
				}
			}
		}
		nodes = append(nodes, n)
	}

	return nodes
}
