package httpapi

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"nftables-forward/web/internal/sysstat"
	"nftables-forward/web/internal/traffic"
)

func (s *Server) handleTrafficHourly(c *gin.Context) {
	now := time.Now()
	if s.Traffic == nil {
		c.JSON(http.StatusOK, traffic.EmptyResponse(now))
		return
	}
	c.JSON(http.StatusOK, s.Traffic.Snapshot(now))
}

func (s *Server) handleSystemStats(c *gin.Context) {
	st := s.SysStat.Collect()
	st.Version = s.Version
	status := s.cachedServiceStatus(c.Request.Context())
	st.Nftables = sysstat.NftablesStatus{
		Status:  status,
		Running: status == "运行中",
	}
	c.JSON(http.StatusOK, st)
}
