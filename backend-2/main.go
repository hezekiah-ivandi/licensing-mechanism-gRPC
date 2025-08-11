package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"os"
	"time"

	"github.com/hezekiah-ivandi/grpc-simulation/backend-2/internal/utils"
	pingpb "github.com/hezekiah-ivandi/grpc-simulation/backend-2/proto/ping"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func loadCert() (credentials.TransportCredentials){
	//Load client cert
	cert, err := tls.LoadX509KeyPair("/app/certs/client.crt", "/app/certs/client.key")
	if err != nil {
		log.Fatalf("Failed to load client cert: %v", err)
	}

	//Load CA cert (to validate server)
	caCert, err := os.ReadFile("/app/certs/ca.crt")
	if err != nil {
		log.Fatalf("Failed to read CA cert: %v", err)
	}

	certPool := x509.NewCertPool()
	certPool.AppendCertsFromPEM(caCert)

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs: certPool,
		InsecureSkipVerify: false,
	}

	
	return credentials.NewTLS(tlsConfig)
}

func main() {	
	//Load client cert
	creds := loadCert()

	//Check license
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second);
	utils.VerifyLicenseOrExit(ctx, creds)
	cancel()

	
	//If authorized proceeds connection with BE-Main
	opts := append(utils.AuthInterceptor(), grpc.WithTransportCredentials(creds))
	conn, err := grpc.NewClient("dns:///host.docker.internal:50051", opts...)
	
	if err != nil{
		log.Fatalf("Failed to create client: %v", err)
	}

	defer conn.Close();

	c := pingpb.NewPingServiceClient(conn)

	// Start connection in background
	ready := make(chan struct{})
	go func(){
		if err := startStreaming(c, ready); err != nil {
			log.Fatal("License check failed. Exiting...")
			os.Exit(1)
		}
	}()

	// Wait until connected to main backend before proceeding with main business logic... 
	<-ready

	//Actual business logic
	for {
		log.Println("---!License is authorized, Business logic IS RUNNING v4!---")
		time.Sleep(5 * time.Second)
	}
}

func startStreaming(client pingpb.PingServiceClient, ready chan<- struct{}) error {
	stream, err := client.Ping(context.Background())
	if err != nil {
		return err
	}
	close(ready)
	for {
		resp, err := stream.Recv()
		if err == io.EOF{
			log.Println("Stream closed by server.")
			return err
		}

		if err != nil {
			log.Printf("Error receiving from stream: %v", err)
			return err
		}

		if resp.KillSwitch{
			log.Println("Received kill switch from server. Exiting...")
			os.Exit(1)
		}

		log.Printf("Main backend response: %s", resp.Message)
	}
}