package httpapi

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"nftables-forward/web/internal/nft"
)

func (s *Server) handleListRules(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	size, _ := strconv.Atoi(c.DefaultQuery("size", "10"))
	if page < 1 {
		page = 1
	}
	if size < 1 || size > 100 {
		size = 10
	}

	list, total := s.NftMgr.Page(page, size)
	isGFW := false
	if s.GFW != nil {
		isGFW = s.GFW.IsBlocked()
	}
	c.JSON(http.StatusOK, gin.H{
		"rules":       list,
		"total":       total,
		"gfw_blocked": isGFW,
	})
}

func (s *Server) handleAddRule(c *gin.Context) {
	var input nft.RuleInput
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效输入"})
		return
	}

	rule, err := s.NftMgr.AddRule(c.Request.Context(), input)
	if err != nil {
		switch {
		case errors.Is(err, nft.ErrPortConflict), errors.Is(err, nft.ErrEngineUninstalled):
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		default:
			if isValidationErr(err) {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			} else {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			}
		}
		return
	}
	c.JSON(http.StatusCreated, rule)
}

func (s *Server) handleBatchAddRules(c *gin.Context) {
	var input struct {
		Rules []nft.RuleInput `json:"rules"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效输入"})
		return
	}

	added, failed, err := s.NftMgr.BatchAddRules(c.Request.Context(), input.Rules)
	if err != nil {
		if errors.Is(err, nft.ErrEngineUninstalled) {
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"added":  added,
		"failed": failed,
	})
}

func (s *Server) handleUpdateRule(c *gin.Context) {
	id := c.Param("id")
	var input nft.RuleInput
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效输入"})
		return
	}

	if err := s.NftMgr.UpdateRule(c.Request.Context(), id, input); err != nil {
		switch {
		case errors.Is(err, nft.ErrRuleNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		case errors.Is(err, nft.ErrPortConflict), errors.Is(err, nft.ErrEngineUninstalled):
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		default:
			if isValidationErr(err) {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			} else {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			}
		}
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "规则已更新"})
}

func (s *Server) handleDeleteRule(c *gin.Context) {
	id := c.Param("id")
	if err := s.NftMgr.DeleteRule(c.Request.Context(), id); err != nil {
		switch {
		case errors.Is(err, nft.ErrRuleNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		case errors.Is(err, nft.ErrEngineUninstalled):
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		}
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "规则已删除"})
}

func (s *Server) handleResetRule(c *gin.Context) {
	id := c.Param("id")
	if err := s.NftMgr.ResetRuleUsage(c.Request.Context(), id); err != nil {
		switch {
		case errors.Is(err, nft.ErrRuleNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		case errors.Is(err, nft.ErrEngineUninstalled):
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		}
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "流量已重置并恢复"})
}

func (s *Server) handleUpdateQuota(c *gin.Context) {
	id := c.Param("id")
	var input struct {
		QuotaGB float64 `json:"quota_gb"`
	}
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效输入"})
		return
	}
	if err := s.NftMgr.UpdateQuota(c.Request.Context(), id, input.QuotaGB); err != nil {
		switch {
		case errors.Is(err, nft.ErrRuleNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		case errors.Is(err, nft.ErrEngineUninstalled):
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		default:
			if isValidationErr(err) {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			} else {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			}
		}
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "配额已更新"})
}

func (s *Server) handleSetRuleEnabled(c *gin.Context) {
	id := c.Param("id")
	var input struct {
		Enabled *bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&input); err != nil || input.Enabled == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效输入，缺少 enabled 参数"})
		return
	}
	rule, err := s.NftMgr.SetRuleEnabled(c.Request.Context(), id, *input.Enabled)
	if err != nil {
		switch {
		case errors.Is(err, nft.ErrRuleNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		case errors.Is(err, nft.ErrQuotaExceeded), errors.Is(err, nft.ErrEngineUninstalled):
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		}
		return
	}
	msg := "规则已暂停"
	if rule.Enabled {
		msg = "规则已启用"
	}
	c.JSON(http.StatusOK, gin.H{
		"message": msg,
		"rule":    rule,
	})
}

func isValidationErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	for _, kw := range []string{"无效", "必须", "之间", "不支持", "不能为空"} {
		if containsStr(msg, kw) {
			return true
		}
	}
	return false
}

func containsStr(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && indexOf(s, sub) >= 0
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
