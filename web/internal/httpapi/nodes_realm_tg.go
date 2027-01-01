package httpapi

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"nftables-forward/web/internal/config"
	"nftables-forward/web/internal/node"
	"nftables-forward/web/internal/realm"
	"nftables-forward/web/internal/validation"
)

func (s *Server) handleLocalNodes(c *gin.Context) {
	nodes := node.InspectLocalNodes(c.Request.Context(), s.Runner, s.PublicIP)
	c.JSON(http.StatusOK, gin.H{"nodes": nodes})
}

func (s *Server) handleNodesOverview(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"nodes": s.Master.Snapshot()})
}

func (s *Server) handleNodesManageList(c *gin.Context) {
	// Never return plaintext tokens to browser clients.
	c.JSON(http.StatusOK, gin.H{"nodes": s.CfgMgr.ListNodesMasked()})
}

func (s *Server) handleNodesManageAdd(c *gin.Context) {
	var input struct {
		Name  string `json:"name"`
		URL   string `json:"url"`
		Token string `json:"token"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效输入"})
		return
	}
	if input.Name == "" || input.URL == "" || input.Token == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "节点名称、地址和 Token 不能为空"})
		return
	}
	created, err := s.CfgMgr.AddNode(input.Name, input.URL, input.Token)
	if err != nil {
		if isValidationErr(err) || containsStr(err.Error(), "禁止") || containsStr(err.Error(), "仅允许") || containsStr(err.Error(), "不应包含") || containsStr(err.Error(), "不允许") || containsStr(err.Error(), "缺少") {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存配置失败: " + err.Error()})
		return
	}
	log.Printf("新增监控节点: %s (%s, id=%s)", created.Name, created.URL, created.ID)
	c.JSON(http.StatusOK, gin.H{
		"message": "节点已添加",
		"node": config.NodeView{
			ID:          created.ID,
			Name:        created.Name,
			URL:         created.URL,
			TokenMasked: validation.MaskNodeToken(created.Token),
		},
	})
}

func (s *Server) handleNodesManageDelete(c *gin.Context) {
	idOrIdx := c.Param("id")
	removed, err := s.CfgMgr.DeleteNode(idOrIdx)
	if err != nil {
		if errors.Is(err, config.ErrNodeNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存配置失败: " + err.Error()})
		return
	}
	log.Printf("删除监控节点: %s (%s, id=%s)", removed.Name, removed.URL, removed.ID)
	c.JSON(http.StatusOK, gin.H{"message": "节点已删除"})
}

func (s *Server) handleRemoteNodeConfig(c *gin.Context) {
	key := c.Query("id")
	if key == "" {
		key = c.Query("idx")
	}
	if key == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "缺少 id 参数"})
		return
	}
	target, ok := s.CfgMgr.GetNode(key)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
		return
	}
	status, result, err := s.Master.ProxyToNode(c.Request.Context(), target, http.MethodGet, "/api/node/current-config", nil)
	if err != nil {
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	c.JSON(status, result)
}

func (s *Server) handleRemoteNodeUpdate(c *gin.Context) {
	var input struct {
		NodeID      string `json:"node_id"`
		NodeIdx     *int   `json:"node_idx"`
		NodeType    string `json:"node_type"`
		SNI         string `json:"sni,omitempty"`
		Dest        string `json:"dest,omitempty"`
		Port        int    `json:"port,omitempty"`
		ShortID     string `json:"short_id,omitempty"`
		Fingerprint string `json:"fingerprint,omitempty"`
		SpiderX     string `json:"spider_x,omitempty"`
		Password    string `json:"password,omitempty"`
		Method      string `json:"method,omitempty"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数错误: " + err.Error()})
		return
	}

	key := input.NodeID
	if key == "" && input.NodeIdx != nil {
		key = strconv.Itoa(*input.NodeIdx)
	}
	if key == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "缺少 node_id"})
		return
	}
	target, ok := s.CfgMgr.GetNode(key)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
		return
	}

	var apiPath string
	var body []byte
	switch input.NodeType {
	case "xray":
		apiPath = "/api/node/update-xray"
		body, _ = json.Marshal(map[string]any{
			"sni":         input.SNI,
			"dest":        input.Dest,
			"port":        input.Port,
			"short_id":    input.ShortID,
			"fingerprint": input.Fingerprint,
			"spider_x":    input.SpiderX,
		})
	case "ss":
		apiPath = "/api/node/update-ss"
		body, _ = json.Marshal(map[string]any{
			"port":     input.Port,
			"password": input.Password,
			"method":   input.Method,
		})
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "不支持的节点类型，应为 xray 或 ss"})
		return
	}

	status, result, err := s.Master.ProxyToNode(c.Request.Context(), target, http.MethodPost, apiPath, body)
	if err != nil {
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	c.JSON(status, result)
}

func (s *Server) handleListRealmRules(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"rules": s.RealmMgr.List()})
}

func (s *Server) handleAddRealmRule(c *gin.Context) {
	var rule realm.RealmRule
	if err := c.ShouldBindJSON(&rule); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的规则数据"})
		return
	}
	created, err := s.RealmMgr.AddRule(c.Request.Context(), rule, s.NftMgr.HasLocalPort)
	if err != nil {
		switch {
		case errors.Is(err, realm.ErrPortConflict), errors.Is(err, realm.ErrEngineUninstalled):
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		default:
			if isValidationErr(err) {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			} else {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "配置应用失败: " + err.Error()})
			}
		}
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Realm 规则保存成功", "rule": created})
}

func (s *Server) handleDeleteRealmRule(c *gin.Context) {
	id := c.Param("id")
	if err := s.RealmMgr.DeleteRule(c.Request.Context(), id); err != nil {
		switch {
		case errors.Is(err, realm.ErrRuleNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		case errors.Is(err, realm.ErrEngineUninstalled):
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": "配置应用失败: " + err.Error()})
		}
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "Realm 规则已删除"})
}

func (s *Server) handleGetTGConfig(c *gin.Context) {
	cfg := s.CfgMgr.TelegramSnapshot()
	cfg.BotToken = validation.MaskBotToken(cfg.BotToken)
	c.JSON(http.StatusOK, cfg)
}

func (s *Server) handleSaveTGConfig(c *gin.Context) {
	var cfg config.TelegramConfig
	if err := c.ShouldBindJSON(&cfg); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效配置"})
		return
	}
	if cfg.ReportTime == "" {
		cfg.ReportTime = "08:00"
	}
	if _, err := time.Parse("15:04", cfg.ReportTime); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "推送时间格式无效，应为 HH:MM"})
		return
	}
	if err := s.CfgMgr.UpdateTelegram(cfg); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存配置失败: " + err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "TG 配置已保存"})
}

func (s *Server) handleTestTG(c *gin.Context) {
	if err := s.TG.SendSync(c.Request.Context(), "🔔 <b>Forward Pro 消息通知测试</b>\n\nTelegram 机器人连通正常！"); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "测试发送失败: " + err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "测试消息已发送"})
}
