<?php
header("X-Frame-Options: DENY");
header("X-Content-Type-Options: nosniff");
header("Referrer-Policy: no-referrer");
header("Permissions-Policy: geolocation=(), microphone=(), camera=()");
header("Content-Security-Policy: default-src 'self' https: data:; script-src 'self' https:; style-src 'self' 'unsafe-inline' https:; img-src 'self' https: data:; frame-ancestors 'none'");

session_start();
$now=time();
if(!isset($_SESSION['r']))$_SESSION['r']=[];
$_SESSION['r']=array_filter($_SESSION['r'],fn($t)=>$now-$t<10);
$_SESSION['r'][]=$now;
if(count($_SESSION['r'])>25){http_response_code(429);include("blocked.html");exit;}

$ua=$_SERVER['HTTP_USER_AGENT']??'';
if(preg_match('/bot|crawl|spider|wget|curl|python|scrapy|headless/i',$ua)){http_response_code(403);include("blocked.html");exit;}

$bad=['.php','.phtml','.phar','.sh','.exe','.cgi','.pl','.py'];
foreach($_FILES as $f){
$e=strtolower(strrchr($f['name'],'.'));
if(in_array($e,$bad)){http_response_code(403);exit;}
}
?>