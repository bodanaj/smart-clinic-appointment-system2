const tokenKey='sc_token';
export function getToken(){return localStorage.getItem(tokenKey)}
export function setToken(value){if(value)localStorage.setItem(tokenKey,value);else localStorage.removeItem(tokenKey)}
export async function api(path,{method='GET',body}={}){
 const token=getToken();
 const response=await fetch(path,{method,headers:{'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})},...(body?{body:JSON.stringify(body)}:{})});
 const data=await response.json().catch(()=>({detail:'Server returned an invalid response'}));
 if(!response.ok)throw new Error(data.detail||data.message||'Request failed');
 return data;
}