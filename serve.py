from http.server import HTTPServer, SimpleHTTPRequestHandler

def run():
    server_address = ('localhost', 8080)
    print("Starting Phishing Guard test sandbox server at http://localhost:8080...")
    print("Access the test cases via:")
    print("  - Clean Case:  http://localhost:8080/tests/test_clean.html")
    print("  - Medium Case: http://localhost:8080/tests/test_medium.html")
    print("  - High Case:   http://localhost:8080/tests/test_high.html")
    print("\nPress Ctrl+C to terminate the server.")
    
    httpd = HTTPServer(server_address, SimpleHTTPRequestHandler)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nTerminating local server...")
        httpd.server_close()

if __name__ == "__main__":
    run()
