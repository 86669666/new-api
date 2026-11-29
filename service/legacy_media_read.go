package service

import (
	"bytes"
	"net/http"
	"time"

	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
)

// ServeLegacyMediaContent delivers only the retained representation after
// cutover. A missing or rejected frozen binding must never fall back upstream.
func ServeLegacyMediaContent(c *gin.Context, route model.LegacyMediaRoute) (bool, error) {
	frozen, err := model.ReadLegacyMediaContent(c.Request.Context(), route, time.Now())
	if err != nil || frozen == nil {
		return false, err
	}
	if !time.Now().Before(frozen.ExpiresAt) {
		return false, model.ErrLegacyMediaUnproven
	}
	c.Header("Cache-Control", "private, no-store")
	c.Header("Content-Security-Policy", "sandbox; default-src 'none'")
	c.Header("Referrer-Policy", "no-referrer")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Content-Type", frozen.MIME)
	c.Header("ETag", `"`+frozen.Digest+`"`)
	if route.Family == model.LegacyMidjourneyImage {
		c.Data(http.StatusOK, frozen.MIME, frozen.Data)
	} else {
		ServePrivateMediaContent(c, frozen.Data)
	}
	return true, nil
}

// ServePrivateMediaContent writes already-authorized bytes with Range and
// conditional response handling.
func ServePrivateMediaContent(c *gin.Context, data []byte) {
	http.ServeContent(privateMediaResponseWriter{c.Writer}, c.Request, "", time.Time{}, bytes.NewReader(data))
}

// ServeContent removes Cache-Control on range and precondition errors.
type privateMediaResponseWriter struct {
	http.ResponseWriter
}

func (w privateMediaResponseWriter) WriteHeader(status int) {
	w.Header().Set("Cache-Control", "private, no-store")
	if status >= http.StatusBadRequest {
		w.Header().Del("Content-Disposition")
	}
	w.ResponseWriter.WriteHeader(status)
}
