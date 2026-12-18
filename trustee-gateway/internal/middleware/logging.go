package middleware

import (
	"time"

	"github.com/gin-gonic/gin"
	"github.com/sirupsen/logrus"
)

// Logger returns a middleware that logs requests
func Logger() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		path := c.Request.URL.Path

		// Process request
		c.Next()

		// Log request details
		latency := time.Since(start)
		clientIP := c.ClientIP()
		method := c.Request.Method
		statusCode := c.Writer.Status()

		logrus.WithFields(logrus.Fields{
			"client_ip":  clientIP,
			"duration":   latency,
			"method":     method,
			"path":       path,
			"status":     statusCode,
			"user_agent": c.Request.UserAgent(),
		}).Info("Request processed")
	}
}
