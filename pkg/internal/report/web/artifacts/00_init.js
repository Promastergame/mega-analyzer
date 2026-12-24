  var dataEl = document.getElementById('artifacts-data');
  if(!dataEl) return;
  var view; try { view = JSON.parse(dataEl.textContent); } catch(e){ return; }
  if(!view || !view.items) return;
  var items = {};
  view.items.forEach(function(it){ items[it.id] = it; });
  var allowExport = view.allow_export === true;
  function shouldHideImage(item){
    if(view.no_image_blur === true || !item || !item.image) return false;
    var preview = item.image.preview;
    if(preview) return !!item.image.sensitive_label || preview.blur === true || preview.status !== 'checked';
    return !!item.image.sensitive_label;
  }
  var iconCopySvg = '<svg viewBox="0 0 24 24" style="width:16px;height:16px;stroke:currentColor;stroke-width:2;fill:none;stroke-linecap:round;stroke-linejoin:round;display:block;" aria-hidden="true"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>';
  var iconCheckSvg = '<svg viewBox="0 0 24 24" style="width:16px;height:16px;stroke:#51cf66;stroke-width:2;fill:none;stroke-linecap:round;stroke-linejoin:round;display:block;"><path d="M5 12l5 5l10 -10" /></svg>';

