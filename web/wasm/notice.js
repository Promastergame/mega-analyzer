"use strict";
(() => {
  const dialog=document.getElementById("browserNotice");if(!dialog)return;
  const preference="ma-browser-notice-hidden",remember=document.getElementById("browserNoticeRemember");
  let historyDetail;
  const history=document.getElementById("browserHistoryNotice");
  function historyText(language){
    if(!historyDetail||!history)return;
    const ru=language==="ru",count=historyDetail.removed.length;
    document.getElementById("browserHistoryText").textContent=(count?(ru?"Для освобождения памяти удалено старых запусков: "+count+". ":"Removed "+count+" older runs to free memory. "):"")+(historyDetail.oversized?(ru?"Последний результат сохранён, но превышает бюджет истории 256 МиБ. Скачайте нужные файлы.":"The latest result is kept but exceeds the 256 MiB history budget. Download the files you need."):(ru?"История хранит до 10 запусков и 256 МиБ данных. Скачайте нужные результаты.":"History keeps up to 10 runs and 256 MiB of data. Download the results you need."));
    document.getElementById("browserHistoryClose").setAttribute("aria-label",ru?"Закрыть":"Close");
  }
  document.getElementById("browserHistoryClose")?.addEventListener("click",()=>{history.hidden=true;});
  window.addEventListener("mega:history-pruned",event=>{historyDetail=event.detail;historyText(typeof uiLang==="string"?uiLang:"en");if(history)history.hidden=false;});
  function setLanguage(language){
    historyText(language);
    const ru=language==="ru";
    document.getElementById("browserNoticeTitle").textContent=ru?"Перед началом":"Before you start";
    document.getElementById("browserNoticeText").textContent=ru?"Файлы остаются на вашем устройстве. Скачайте результаты перед закрытием или обновлением страницы.":"Files stay on your device. Save your results before closing or refreshing this page.";
    document.getElementById("browserNoticeRememberText").textContent=ru?"Больше не показывать":"Don't show again";
    document.getElementById("browserNoticeAccept").textContent=ru?"Понятно":"Got it";
    document.getElementById("browserNoticeClose").setAttribute("aria-label",ru?"Закрыть":"Close");
  }
  function close(){
    if(remember.checked)try{localStorage.setItem(preference,"1");}catch{}
    dialog.close();document.getElementById("dz")?.focus({preventScroll:true});
  }
  document.getElementById("browserNoticeClose").addEventListener("click",close);
  document.getElementById("browserNoticeAccept").addEventListener("click",close);
  dialog.addEventListener("cancel",event=>{event.preventDefault();close();});
  dialog.addEventListener("click",event=>{
    if(event.target!==dialog)return;const box=dialog.getBoundingClientRect();
    if(event.clientX<box.left||event.clientX>box.right||event.clientY<box.top||event.clientY>box.bottom)close();
  });
  window.MegaBrowserNotice={setLanguage};
  document.addEventListener("DOMContentLoaded",()=>{
    setLanguage(typeof uiLang==="string"?uiLang:"en");
    try{if(localStorage.getItem(preference)==="1")return;}catch{}
    dialog.showModal();
  },{once:true});
})();
