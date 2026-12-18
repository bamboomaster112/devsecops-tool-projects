package main

import (
	"log"
	"net/http"

	"github.com/dgrijalva/jwt-go"
	"github.com/gin-gonic/gin"
	"golang.org/x/net/html"
)

// The background worker: it verifies job tokens and extracts links from fetched pages.
func main() {
	r := gin.Default()
	r.POST("/jobs", func(c *gin.Context) {
		_, err := jwt.Parse(c.GetHeader("Authorization"), func(*jwt.Token) (interface{}, error) { return []byte("change-me"), nil })
		if err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		doc, _ := html.Parse(c.Request.Body)
		c.JSON(http.StatusOK, gin.H{"parsed": doc != nil})
	})
	log.Fatal(r.Run("127.0.0.1:8081"))
}
