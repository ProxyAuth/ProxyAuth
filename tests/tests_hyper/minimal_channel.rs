use proxyauth::hyper_web::{App, HttpResponse, HttpServer, web};
use std::net::TcpListener;

async fn hello() -> HttpResponse {
    HttpResponse::Ok().body("ok")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn minimal_channel_test() {
    let lst = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = lst.local_addr().unwrap().port();
    let server = HttpServer::new(|| App::new().default_service(web::to(hello)))
        .workers(2)
        .listen(lst)
        .unwrap()
        .run();
    let server_handle = server.handle().clone();
    let server = tokio::spawn(server);

    let client = reqwest::Client::builder().http1_only().build().unwrap();
    let r = client
        .get(format!("http://127.0.0.1:{port}/hello"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "ok");

    server_handle.shutdown();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .expect("server must stop after shutdown");

    assert!(
        client
            .get(format!("http://127.0.0.1:{port}/hello"))
            .send()
            .await
            .is_err()
    );
}
