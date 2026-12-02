//! Regenerate public fixtures with ephemeral software keys. No secret keys are written.
use anyhow::Result;
use serde_json::json;
use signet_core::identity::LocalIdentity;
#[tokio::main]
async fn main() -> Result<()> {
    let mut cases = Vec::new();
    for es256 in [false, true] {
        let agent = LocalIdentity::create("https://agent.example/interoperability", es256).await?;
        let args = json!({"bucket":"fixture","key":"approved.txt"});
        let aud = "did:webvh:fixture:wallet.example";
        let op = "s3.object.get.v1";
        let time = 2_000_000_000;
        let claims = json!({"ver":1,"iss":agent.did,"aud":aud,"sub":"fixture-grant","op":op,"args":args,"iat":time,"exp":time+60,"jti":"ABEiM0RVZneImaq7zN3u_w"});
        let compact = agent.sign("signet-intent+jwt", &claims).await?;
        cases.push(json!({"history":agent.history, "issuer":agent.did,"token":compact,"time":time,
            "audience":aud,"op":op,"args":args,
            "reject":[{"time":time+60},{"audience":"did:webvh:other:wallet.example"},{"args":{"bucket":"fixture","key":"different.txt"}},{"op":"github.issue.comment.v1"}]}));
    }
    println!("{}", serde_json::to_string_pretty(&cases)?);
    Ok(())
}
