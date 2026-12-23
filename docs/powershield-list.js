// The list of settings: search it, keep only what -Fix can change, and tick the modules that go into the two commands.
(function () {
  'use strict';
  var work = document.querySelector('.work'); if (!work) return;
  var say = work.dataset, mods = [].slice.call(work.querySelectorAll('.mod')), id = function (x) { return document.getElementById(x); };
  var q = id('q'), only = id('only'), count = id('count'), none = id('none'), dry = id('dry'), fix = id('fix'), was = null;
  function plain(s) { return s.toLowerCase().replace(/\u00a0/g, ' ').replace(/[أإآ]/g, 'ا').replace(/ة/g, 'ه').replace(/ى/g, 'ي'); }
  function many(n) { return n === 1 ? say.n1 : n === 2 ? say.n2 : n + ' ' + (n < 11 ? say.few : say.many); }
  function sift() {
    var w = plain(q.value.trim()), asked = !!w || only.checked, n = 0;
    if (asked && !was) was = mods.map(function (m) { return m.querySelector('details').open; });
    mods.forEach(function (m, i) {
      var d = m.querySelector('details'), whole = w && plain(d.querySelector('summary b').textContent + ' ' + m.id).indexOf(w) >= 0, k = 0;
      [].forEach.call(d.querySelectorAll('tbody tr'), function (r) {
        var yes = (!w || whole || plain(r.textContent).indexOf(w) >= 0) && (!only.checked || r.hasAttribute('data-fix'));
        r.hidden = !yes; if (yes) k++;
      });
      m.hidden = !k; d.open = asked ? !!k : was ? was[i] : d.open; n += k;
    });
    if (!asked) was = null;
    count.textContent = asked && n ? many(n) : ''; none.hidden = n > 0;
  }
  // a command breaks after a space or a comma and never inside an option
  function put(box, line) {
    box.textContent = '';
    line.split(/([^ ,]*[ ,])/).forEach(function (x) { if (!x) return; var s = document.createElement('span'); s.textContent = x; box.appendChild(s); box.appendChild(document.createElement('wbr')); });
  }
  // the script takes whole modules, so the ticks are on modules and the commands name them
  function write() {
    var list = [].map.call(work.querySelectorAll('.pick input:checked'), function (x) { return x.value; }).join(',');
    put(dry, '.\\PowerShield.ps1 -DryRun' + (list ? ' -Module ' + list : '')); put(fix, '.\\PowerShield.ps1 -Fix -Module ' + list);
    fix.closest('li').classList.toggle('empty', !list);
  }
  q.addEventListener('input', sift); only.addEventListener('change', sift);
  work.addEventListener('change', function (e) { if (e.target.closest('.pick')) write(); });
  document.querySelector('.find').hidden = false; work.classList.add('can'); sift(); write();
})();
