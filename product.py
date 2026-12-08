PRODUCT = {'slug': 'frame-boundary',
 'name': 'Frame Boundary',
 'pitch_ar': 'يحلّل حماية تضمين صفحات الحساب أو الإدارة، ويقارن قرار CSP مع الترويسة القديمة '
             'X-Frame-Options.',
 'mission_ar': 'صفحة إدارة الطلبات ما مفروض تكون مضمّنة حتى من موقعك نفسه. بعد تغيير إعداد الخادم، '
               'تحقّق إذا طبقتا الحماية توصلان لنفس القرار.',
 'interpret_ar': 'CSP تمنع كل التضمين، بينما X-Frame-Options تسمح للمصدر نفسه. النتيجة قد تختلف '
                 'بين المتصفحات؛ الاختلاف ليس وحده دليلاً على إمكانية تضمين الصفحة.',
 'next_ar': 'إذا كان قرار التطبيق هو منع كل التضمين، وحّد السياسة مع X-Frame-Options: DENY.',
 'limit_ar': 'لا يختبر تضميناً فعلياً ولا إصدار متصفح معيناً ولا يقرأ سياسات واردة من ردود أخرى.',
 'target': 'low',
 'group': 'web',
 'group_ar': 'أمن الويب',
 'format_ar': 'ترويسات HTTP نصية محفوظة، أو JSON فيه headers',
 'example': 'examples/framing-audit.txt',
 'command': 'framing-audit',
 'view_title': 'حدود التضمين داخل التطبيقات',
 'view_metrics': [['frame_ancestor_policies', 'سياسات مرجع التضمين'],
                  ['explicit_xfo', 'وجود X-Frame-Options']]}
