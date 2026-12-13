package httpapi

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/gin-gonic/gin"

	"nftables-forward/web/internal/node"
	"nftables-forward/web/internal/validation"
)

func (s *Server) handleMetrics(c *gin.Context) {
	hostname, _ := os.Hostname()
	c.JSON(http.StatusOK, gin.H{
		"hostname":  hostname,
		"timestamp": time.Now().Unix(),
		"rules":     s.NftMgr.Snapshot(),
	})
}

func (s *Server) handleNodeCurrentConfig(c *gin.Context) {
	result := gin.H{}

	if sum, err := node.ParseXrayConfig(s.XrayConfigPath, s.XrayClientPath); err == nil {
		xray := gin.H{}
		if sum.Port > 0 {
			xray["port"] = sum.Port
		}
		if sum.Dest != "" {
			xray["dest"] = sum.Dest
		}
		if sum.SNI != "" {
			xray["sni"] = sum.SNI
		}
		if sum.ShortID != "" {
			xray["short_id"] = sum.ShortID
		}
		if sum.Fingerprint != "" {
			xray["fingerprint"] = sum.Fingerprint
		}
		if sum.SpiderX != "" {
			xray["spider_x"] = sum.SpiderX
		}
		result["xray"] = xray
	}

	if sum, err := node.ParseSSConfig(s.SSConfigPath); err == nil {
		ss := gin.H{}
		if sum.Port > 0 {
			ss["port"] = sum.Port
		}
		if sum.Method != "" {
			ss["method"] = sum.Method
		}
		// Never return plaintext password.
		result["ss"] = ss
	}

	c.JSON(http.StatusOK, result)
}

func (s *Server) handleNodeUpdateXray(c *gin.Context) {
	if _, err := os.Stat(s.XrayConfigPath); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Xray 未安装"})
		return
	}

	var req struct {
		SNI         string `json:"sni"`
		Dest        string `json:"dest"`
		Port        int    `json:"port"`
		ShortID     string `json:"short_id"`
		Fingerprint string `json:"fingerprint"`
		SpiderX     string `json:"spider_x"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数错误: " + err.Error()})
		return
	}

	if req.Port != 0 && !validation.ValidatePortInt(req.Port) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "端口无效 (1-65535)"})
		return
	}
	if req.SNI != "" && !(validation.ReDomain.MatchString(req.SNI) && len(req.SNI) <= 253) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "SNI 不是合法域名"})
		return
	}
	if req.Dest != "" && !validation.ValidateDest(req.Dest) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "dest 地址无效，应为 host:port 或 [IPv6]:port 格式"})
		return
	}
	if req.ShortID != "" && !validation.ValidateShortID(req.ShortID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "short_id 必须为偶数长度的十六进制（≤16 位）"})
		return
	}
	if req.Fingerprint != "" && !validation.ValidFingerprints[req.Fingerprint] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "fingerprint 取值不在支持列表内"})
		return
	}
	if !validation.ValidateSpiderX(req.SpiderX) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "spider_x 必须以 / 开头且不含空白或特殊字符"})
		return
	}

	s.Applier.Lock()
	defer s.Applier.Unlock()

	if err := s.Applier.ModifyAndApplyServiceConfig(
		c.Request.Context(),
		s.XrayConfigPath,
		"xray",
		s.Applier.XrayValidateFunc(s.XrayBinPath),
		func(data []byte) ([]byte, error) {
			var cfg map[string]any
			if err := json.Unmarshal(data, &cfg); err != nil {
				return nil, &node.ConfigValidationError{Err: err}
			}

			inbounds, ok := cfg["inbounds"].([]any)
			if !ok || len(inbounds) == 0 {
				return nil, &node.ConfigValidationError{Err: errors.New("配置中未找到 inbounds")}
			}
			ib, ok := inbounds[0].(map[string]any)
			if !ok {
				return nil, &node.ConfigValidationError{Err: errors.New("inbounds[0] 格式错误")}
			}

			if req.Port > 0 {
				ib["port"] = req.Port
			}
			if ss, ok := ib["streamSettings"].(map[string]any); ok {
				if rs, ok := ss["realitySettings"].(map[string]any); ok {
					if req.SNI != "" {
						rs["serverNames"] = []string{req.SNI}
						if req.Dest != "" {
							rs["dest"] = req.Dest
						} else {
							rs["dest"] = req.SNI + ":443"
						}
					} else if req.Dest != "" {
						rs["dest"] = req.Dest
					}
					if req.ShortID != "" {
						rs["shortIds"] = []string{req.ShortID}
					}
				}
			}

			return json.MarshalIndent(cfg, "", "  ")
		},
	); err != nil {
		var valErr *node.ConfigValidationError
		if errors.As(err, &valErr) {
			c.JSON(http.StatusBadRequest, gin.H{"error": valErr.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Xray 配置应用失败: " + err.Error()})
		return
	}

	if err := node.UpdateXrayClientLink(c.Request.Context(), s.XrayConfigPath, s.XrayClientPath, req.Fingerprint, req.SpiderX, s.PublicIP); err != nil {
		log.Printf("[远程配置] 更新 reclient.json 失败: %v", err)
	}

	changed := []string{}
	if req.SNI != "" {
		changed = append(changed, "sni")
	}
	if req.Dest != "" {
		changed = append(changed, "dest")
	}
	if req.Port != 0 {
		changed = append(changed, "port")
	}
	if req.ShortID != "" {
		changed = append(changed, "short_id")
	}
	if req.Fingerprint != "" {
		changed = append(changed, "fingerprint")
	}
	if req.SpiderX != "" {
		changed = append(changed, "spider_x")
	}
	log.Printf("[远程配置] Xray Reality 已更新 (来自 %s, 字段: %v)", c.ClientIP(), changed)
	c.JSON(http.StatusOK, gin.H{"message": "Xray Reality 配置已更新并重启", "changed_fields": changed})
}

func (s *Server) handleNodeUpdateSS(c *gin.Context) {
	if _, err := os.Stat(s.SSConfigPath); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Shadowsocks 未安装"})
		return
	}

	var req struct {
		Port     int    `json:"port"`
		Password string `json:"password"`
		Method   string `json:"method"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数错误: " + err.Error()})
		return
	}

	if req.Port != 0 && !validation.ValidatePortInt(req.Port) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "端口无效 (1-65535)"})
		return
	}
	if req.Method != "" && !validation.ValidSSMethods[req.Method] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "加密方式不在支持列表内"})
		return
	}

	s.Applier.Lock()
	defer s.Applier.Unlock()

	if err := s.Applier.ModifyAndApplyServiceConfig(
		c.Request.Context(),
		s.SSConfigPath,
		"shadowsocks",
		nil,
		func(data []byte) ([]byte, error) {
			var cfg map[string]any
			if err := json.Unmarshal(data, &cfg); err != nil {
				return nil, &node.ConfigValidationError{Err: err}
			}

			if req.Port > 0 {
				cfg["server_port"] = req.Port
			}
			if req.Password != "" {
				cfg["password"] = req.Password
			}
			if req.Method != "" {
				cfg["method"] = req.Method
			}

			// Pre-validate Shadowsocks 2022 PSK length under lock against the latest file state!
			effMethod, _ := cfg["method"].(string)
			effPassword, _ := cfg["password"].(string)
			if err := validation.ValidateSS2022Key(effMethod, effPassword); err != nil {
				return nil, &node.ConfigValidationError{Err: err}
			}

			return json.MarshalIndent(cfg, "", "  ")
		},
	); err != nil {
		var valErr *node.ConfigValidationError
		if errors.As(err, &valErr) {
			c.JSON(http.StatusBadRequest, gin.H{"error": valErr.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Shadowsocks 配置应用失败: " + err.Error()})
		return
	}

	changed := []string{}
	if req.Port != 0 {
		changed = append(changed, "port")
	}
	if req.Password != "" {
		changed = append(changed, "password")
	}
	if req.Method != "" {
		changed = append(changed, "method")
	}
	log.Printf("[远程配置] Shadowsocks 已更新 (来自 %s, 字段: %v)", c.ClientIP(), changed)
	c.JSON(http.StatusOK, gin.H{"message": "Shadowsocks 配置已更新并重启", "changed_fields": changed})
}
